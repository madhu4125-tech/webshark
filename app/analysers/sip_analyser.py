"""Pass 2 SIP/SDP dissection, RFC 3261 transaction correlation, and dialog state machine."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import re
import threading
from typing import Any

from app.core.storage import SessionDatabase, SipDialogRecord, SipMessageRecord
from app.core.tshark_runner import TSharkRunner


@dataclass(slots=True)
class SipAnalysisSummary:
    total_dialogs: int
    failed_dialogs: int
    total_retrans: int
    tls_warnings: int


def _extract_tag(header_val: str | None) -> str | None:
    if not header_val:
        return None
    match = re.search(r";\s*tag=([^\s;>]+)", header_val, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _extract_branch(via_val: str | None) -> str | None:
    if not via_val:
        return None
    top_via = via_val.split(",")[0]
    match = re.search(r";\s*branch=([^\s;>]+)", top_via, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _parse_cseq(cseq_val: str | None) -> tuple[int | None, str | None]:
    if not cseq_val:
        return None, None
    parts = cseq_val.strip().split()
    if len(parts) >= 2:
        try:
            return int(parts[0]), parts[1].upper()
        except ValueError:
            return None, parts[-1].upper()
    return None, None


def _parse_sdp_body(sdp_text: str) -> dict[str, Any]:
    """Extract media sessions, connection IPs, codecs, and SRTP/encryption markers."""
    media_sections: list[dict[str, Any]] = []
    session_conn_ip: str | None = None
    crypto_lines: list[str] = []
    rtpmap: dict[str, str] = {}
    current_media: dict[str, Any] | None = None

    for raw_line in sdp_text.splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        kind, val = line[0], line[2:].strip()
        if kind == "c" and current_media is None:
            parts = val.split()
            if len(parts) >= 3:
                session_conn_ip = parts[2].split("/")[0]
        elif kind == "m":
            parts = val.split()
            if len(parts) >= 3:
                port_num = 0
                try:
                    port_num = int(parts[1])
                except ValueError:
                    port_num = 0
                proto = parts[2]
                fmts = parts[3:]
                current_media = {
                    "media_type": parts[0],
                    "port": port_num,
                    "transport": proto,
                    "formats": fmts,
                    "conn_ip": session_conn_ip,
                    "direction": "sendrecv",
                    "encrypted": any(tok in proto.upper() for tok in ("SAVP", "SAVPF", "DTLS")),
                }
                media_sections.append(current_media)
        elif kind == "c" and current_media is not None:
            parts = val.split()
            if len(parts) >= 3:
                current_media["conn_ip"] = parts[2].split("/")[0]
        elif kind == "a":
            if val.startswith("rtpmap:"):
                body = val[len("rtpmap:") :].strip()
                sp = body.split(None, 1)
                if len(sp) == 2:
                    rtpmap[sp[0].strip()] = sp[1].strip()
            elif val.startswith("crypto:"):
                crypto_lines.append(val)
                if current_media is not None:
                    current_media["encrypted"] = True
            elif val in ("sendrecv", "sendonly", "recvonly", "inactive"):
                if current_media is not None:
                    current_media["direction"] = val

    for sec in media_sections:
        sec["codecs"] = [
            f"{fmt}:{rtpmap[fmt]}" if fmt in rtpmap else f"PT:{fmt}"
            for fmt in sec.get("formats", [])
        ]

    return {
        "session_conn_ip": session_conn_ip,
        "media": media_sections,
        "crypto": crypto_lines,
        "has_encryption": bool(crypto_lines) or any(m.get("encrypted") for m in media_sections),
    }


def _find_layer_dict(obj: Any, target_key: str) -> dict[str, Any] | None:
    """Recursively locate a protocol layer dictionary (e.g. 'sip', 'sdp') in TShark JSON."""
    if isinstance(obj, dict):
        if target_key in obj and isinstance(obj[target_key], dict):
            return obj[target_key]
        for val in obj.values():
            found = _find_layer_dict(val, target_key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_layer_dict(item, target_key)
            if found is not None:
                return found
    return None


def _find_first_str(obj: Any, key: str) -> str | None:
    """Depth-first search for the first scalar value stored under ``key``.

    TShark JSON nests most SIP header fields inside ``*_tree`` sub-objects
    (e.g. ``sip.msg_hdr_tree``), so a top-level ``dict.get`` misses them.
    """
    if isinstance(obj, dict):
        if key in obj:
            val = obj[key]
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, (str, int, float)):
                        return str(item)
            elif isinstance(val, (str, int, float)):
                return str(val)
        for child in obj.values():
            found = _find_first_str(child, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_first_str(item, key)
            if found is not None:
                return found
    return None


def _collect_strs(obj: Any, key: str) -> list[str]:
    """Collect every scalar value stored under ``key`` at any depth, in document order."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, val in obj.items():
            if k == key:
                items = val if isinstance(val, list) else [val]
                out.extend(str(i) for i in items if isinstance(i, (str, int, float)))
            if isinstance(val, (dict, list)):
                out.extend(_collect_strs(val, key))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_strs(item, key))
    return out


class SipAnalyser:
    """Extracts SIP/SDP packets via TShark JSON and builds transactions & dialogs."""

    def __init__(self, runner: TSharkRunner, db: SessionDatabase) -> None:
        self.runner = runner
        self.db = db

    def analyse_capture(
        self,
        capture_path: Path,
        cancel_event: threading.Event | None = None,
    ) -> SipAnalysisSummary:
        args = [
            "-Y",
            "sip || tls.handshake",
            "-O",
            "sip,sdp,tls",
            "-T",
            "json",
            # Repeated fields (Via, m= lines...) must be arrays, otherwise
            # json.loads silently keeps only the last duplicate key.
            "--no-duplicate-keys",
        ]
        json_chunks: list[str] = []
        for line in self.runner.stream_lines(
            capture_path=capture_path,
            controlled_args=args,
            cancel_event=cancel_event,
        ):
            json_chunks.append(line)

        frame_ts = self._load_frame_timestamps()
        raw_json = "\n".join(json_chunks).strip()
        packets: list[Any] = []
        if raw_json:
            try:
                loaded = json.loads(raw_json)
                if isinstance(loaded, list):
                    packets = loaded
            except json.JSONDecodeError:
                packets = []

        parsed_messages: list[SipMessageRecord] = []
        seen_frames: set[int] = set()
        tls_handshake_frames: list[tuple[int, float, str, int | None, str, int | None]] = []

        for pkt in packets:
            if not isinstance(pkt, dict):
                continue
            layers = pkt.get("_source", {}).get("layers", {})
            if not isinstance(layers, dict):
                continue

            frame_layer = layers.get("frame", {})
            frame_no = int(str(frame_layer.get("frame.number", "0")).split(",")[0] or "0")
            # TShark JSON may render frame.time_epoch as an ISO string, so use the
            # numeric timestamp already indexed in Pass 1.
            ts_epoch = frame_ts.get(frame_no, 0.0)
            if ts_epoch == 0.0:
                try:
                    ts_epoch = float(str(frame_layer.get("frame.time_epoch", "0")).split(",")[0])
                except ValueError:
                    ts_epoch = 0.0

            src_ip, dst_ip, src_port, dst_port = self._extract_endpoints(layers)

            sip_layer = _find_layer_dict(layers, "sip")
            sdp_layer = _find_layer_dict(layers, "sdp")

            if sip_layer is None and ("tls" in layers or _find_layer_dict(layers, "tls") is not None):
                tls_handshake_frames.append((frame_no, ts_epoch, src_ip, src_port, dst_ip, dst_port))
                continue

            if not isinstance(sip_layer, dict):
                continue

            msg = self._parse_sip_layer(
                frame_no=frame_no,
                ts_epoch=ts_epoch,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                sip_layer=sip_layer,
                sdp_layer=sdp_layer,
            )
            if msg is not None:
                parsed_messages.append(msg)
                seen_frames.add(frame_no)

        if not parsed_messages:
            parsed_messages.extend(self._fallback_messages_from_frames_table(seen_frames))

        parsed_messages.sort(key=lambda m: (m.ts_epoch, m.frame_no))
        dialogs = self._correlate_transactions_and_dialogs(parsed_messages)

        tls_count = 0
        if tls_handshake_frames and not parsed_messages:
            first_f, first_ts, s_ip, s_pt, d_ip, d_pt = tls_handshake_frames[0]
            last_ts = tls_handshake_frames[-1][1]
            tls_count = len(tls_handshake_frames)
            dialogs.append(
                SipDialogRecord(
                    call_id="tls-encrypted-signalling",
                    dialog_type="TLS_ENCRYPTED",
                    caller_uri=f"{s_ip}:{s_pt or ''}",
                    callee_uri=f"{d_ip}:{d_pt or ''}",
                    start_ts=first_ts,
                    answer_ts=None,
                    end_ts=last_ts,
                    state="ENCRYPTED_TLS",
                    final_code=None,
                    setup_ms=None,
                    ring_ms=None,
                    trying_ms=None,
                    ack_delay_ms=None,
                    msg_count=tls_count,
                    retrans_count=0,
                    has_tls_warning=True,
                )
            )
            parsed_messages.append(
                SipMessageRecord(
                    frame_no=first_f,
                    ts_epoch=first_ts,
                    src_ip=s_ip,
                    src_port=s_pt,
                    dst_ip=d_ip,
                    dst_port=d_pt,
                    is_request=True,
                    method="TLS_HANDSHAKE",
                    status_code=None,
                    reason="Encrypted SIP/TLS traffic (headers not cleartext)",
                    request_uri=None,
                    call_id="tls-encrypted-signalling",
                )
            )

        self.db.replace_sip_analysis(parsed_messages, dialogs)

        failed = sum(
            1
            for d in dialogs
            if d.state in ("CALL_FAILED", "CALL_REJECTED", "CALL_TIMEOUT", "REGISTER_FAILED", "NO_ACK")
        )
        total_retrans = sum(d.retrans_count for d in dialogs)
        return SipAnalysisSummary(
            total_dialogs=len(dialogs),
            failed_dialogs=failed,
            total_retrans=total_retrans,
            tls_warnings=tls_count,
        )

    def _load_frame_timestamps(self) -> dict[int, float]:
        conn = self.db.connect()
        return {
            int(r["frame_no"]): float(r["ts_epoch"])
            for r in conn.execute("SELECT frame_no, ts_epoch FROM frames")
        }

    def _fallback_messages_from_frames_table(
        self, seen_frames: set[int]
    ) -> list[SipMessageRecord]:
        """Build basic SIP message records from indexed frames with call_id if JSON had none."""
        conn = self.db.connect()
        rows = conn.execute(
            """
            SELECT frame_no, ts_epoch, src_ip, src_port, dst_ip, dst_port, proto, info, call_id
            FROM frames
            WHERE call_id IS NOT NULL AND call_id != ''
            ORDER BY frame_no ASC
            """
        ).fetchall()

        records: list[SipMessageRecord] = []
        known_methods = {"INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "UPDATE", "INFO"}
        for r in rows:
            f_no = int(r["frame_no"])
            if f_no in seen_frames:
                continue
            info_str = str(r["info"] or "")
            status_code: int | None = None
            reason: str | None = None
            method: str | None = None
            is_request = True

            status_match = re.search(r"\b([1-6]\d\d)\s+([A-Za-z0-9 \-]+)", info_str)
            if status_match:
                is_request = False
                status_code = int(status_match.group(1))
                reason = status_match.group(2).strip()
            else:
                for m_name in known_methods:
                    if re.search(rf"\b{m_name}\b", info_str, flags=re.IGNORECASE):
                        method = m_name
                        break

            records.append(
                SipMessageRecord(
                    frame_no=f_no,
                    ts_epoch=float(r["ts_epoch"]),
                    src_ip=str(r["src_ip"]),
                    src_port=r["src_port"],
                    dst_ip=str(r["dst_ip"]),
                    dst_port=r["dst_port"],
                    is_request=is_request,
                    method=method,
                    status_code=status_code,
                    reason=reason,
                    request_uri=None,
                    call_id=str(r["call_id"]),
                    has_sdp="SDP" in str(r["proto"]).upper(),
                )
            )
        return records

    @staticmethod
    def _extract_endpoints(
        layers: dict[str, Any],
    ) -> tuple[str, str, int | None, int | None]:
        ip_layer = layers.get("ip") or layers.get("ipv6") or {}
        src_ip = str(ip_layer.get("ip.src") or ip_layer.get("ipv6.src") or "—").split(",")[0]
        dst_ip = str(ip_layer.get("ip.dst") or ip_layer.get("ipv6.dst") or "—").split(",")[0]

        udp_layer = layers.get("udp") or {}
        tcp_layer = layers.get("tcp") or {}
        raw_sp = udp_layer.get("udp.srcport") or tcp_layer.get("tcp.srcport")
        raw_dp = udp_layer.get("udp.dstport") or tcp_layer.get("tcp.dstport")

        src_port: int | None = None
        dst_port: int | None = None
        try:
            if raw_sp is not None:
                src_port = int(str(raw_sp).split(",")[0])
        except ValueError:
            src_port = None
        try:
            if raw_dp is not None:
                dst_port = int(str(raw_dp).split(",")[0])
        except ValueError:
            dst_port = None

        return src_ip, dst_ip, src_port, dst_port

    def _parse_sip_layer(
        self,
        frame_no: int,
        ts_epoch: float,
        src_ip: str,
        src_port: int | None,
        dst_ip: str,
        dst_port: int | None,
        sip_layer: dict[str, Any],
        sdp_layer: Any,
    ) -> SipMessageRecord | None:
        def _first_val(key: str) -> str | None:
            return _find_first_str(sip_layer, key)

        call_id = _first_val("sip.Call-ID")
        if not call_id:
            return None

        method = _first_val("sip.Method")
        status_raw = _first_val("sip.Status-Code")
        reason = _first_val("sip.Reason-Phrase")
        req_uri = _first_val("sip.r-uri") or _first_val("sip.Request-Line")
        from_hdr = _first_val("sip.From")
        to_hdr = _first_val("sip.To")
        via_hdr = _first_val("sip.Via")
        cseq_hdr = _first_val("sip.CSeq")
        contact_hdr = _first_val("sip.Contact")

        if reason is None:
            status_line = _first_val("sip.Status-Line")
            if status_line:
                parts = status_line.split(None, 2)
                if len(parts) == 3:
                    reason = parts[2].strip()

        status_code: int | None = None
        if status_raw is not None:
            try:
                status_code = int(status_raw.split()[0])
            except ValueError:
                status_code = None

        is_request = status_code is None
        cseq_num, cseq_method = _parse_cseq(cseq_hdr)
        if not method and is_request and cseq_method:
            method = cseq_method

        sdp_dict: dict[str, Any] | None = None
        has_sdp = False
        if isinstance(sdp_layer, dict):
            has_sdp = True
            media_list: list[dict[str, Any]] = []
            m_items = _collect_strs(sdp_layer, "sdp.media") or _collect_strs(
                sdp_layer, "sdp.media_line"
            )
            c_addrs = _collect_strs(sdp_layer, "sdp.connection_info.address")
            rtpmap: dict[str, str] = {}
            for attr in _collect_strs(sdp_layer, "sdp.media_attr"):
                if attr.startswith("rtpmap:"):
                    sp = attr[len("rtpmap:") :].strip().split(None, 1)
                    if len(sp) == 2:
                        rtpmap[sp[0]] = sp[1]
            enc_flag = "sdp.crypto" in str(sdp_layer) or "SAVP" in str(sdp_layer)
            for idx, m_str in enumerate(m_items):
                parts = str(m_str).split()
                fmts = parts[3:]
                conn_ip = c_addrs[idx] if idx < len(c_addrs) else (c_addrs[0] if c_addrs else "")
                media_list.append(
                    {
                        "media_type": parts[0] if len(parts) > 0 else "audio",
                        "port": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0,
                        "transport": parts[2] if len(parts) > 2 else "RTP/AVP",
                        "conn_ip": conn_ip,
                        "encrypted": enc_flag,
                        "formats": fmts,
                        "codecs": [f"{f}:{rtpmap[f]}" for f in fmts if f in rtpmap],
                    }
                )
            sdp_dict = {"media": media_list, "has_encryption": enc_flag}

        msg_body = _first_val("sip.msg_body")
        if not has_sdp and msg_body and ("v=0" in msg_body or "m=audio" in msg_body):
            has_sdp = True
            sdp_dict = _parse_sdp_body(msg_body)

        header_lines = [
            f"{k}: {v}"
            for k, v in (
                ("Call-ID", call_id),
                ("From", from_hdr),
                ("To", to_hdr),
                ("CSeq", cseq_hdr),
                ("Via", via_hdr),
                ("Contact", contact_hdr),
            )
            if v
        ]

        return SipMessageRecord(
            frame_no=frame_no,
            ts_epoch=ts_epoch,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            is_request=is_request,
            method=method.upper() if method else None,
            status_code=status_code,
            reason=reason,
            request_uri=req_uri,
            call_id=call_id,
            from_hdr=from_hdr,
            from_tag=_extract_tag(from_hdr),
            to_hdr=to_hdr,
            to_tag=_extract_tag(to_hdr),
            via_branch=_extract_branch(via_hdr),
            cseq_num=cseq_num,
            cseq_method=cseq_method,
            contact=contact_hdr,
            has_sdp=has_sdp,
            sdp_json=json.dumps(sdp_dict) if sdp_dict is not None else None,
            is_retrans=False,
            tx_delay_ms=None,
            raw_headers="\n".join(header_lines),
        )

    def _correlate_transactions_and_dialogs(
        self, messages: list[SipMessageRecord]
    ) -> list[SipDialogRecord]:
        """Mark retransmissions, compute transaction delays, and classify dialog outcomes."""
        seen_tx_keys: dict[tuple[Any, ...], float] = {}
        first_invite_ts_by_call: dict[str, float] = {}
        msgs_by_call: dict[str, list[SipMessageRecord]] = defaultdict(list)

        for msg in messages:
            msgs_by_call[msg.call_id].append(msg)

            tx_key = (
                msg.call_id,
                msg.src_ip,
                msg.dst_ip,
                msg.via_branch or "",
                msg.cseq_num,
                msg.cseq_method or msg.method or "",
                "REQ" if msg.is_request else f"RESP:{msg.status_code}",
            )
            if tx_key in seen_tx_keys:
                msg.is_retrans = True
                delta_sec = max(0.0, msg.ts_epoch - seen_tx_keys[tx_key])
                msg.tx_delay_ms = round(delta_sec * 1000.0, 2)
            else:
                seen_tx_keys[tx_key] = msg.ts_epoch

            if msg.is_request and msg.method == "INVITE" and msg.call_id not in first_invite_ts_by_call:
                first_invite_ts_by_call[msg.call_id] = msg.ts_epoch
            elif not msg.is_request and msg.call_id in first_invite_ts_by_call:
                delta_sec = max(0.0, msg.ts_epoch - first_invite_ts_by_call[msg.call_id])
                msg.tx_delay_ms = round(delta_sec * 1000.0, 2)

        dialogs: list[SipDialogRecord] = []
        for call_id, call_msgs in msgs_by_call.items():
            call_msgs.sort(key=lambda m: (m.ts_epoch, m.frame_no))
            first_msg = call_msgs[0]
            last_msg = call_msgs[-1]

            methods_present = {m.method for m in call_msgs if m.method}
            statuses = [m.status_code for m in call_msgs if m.status_code is not None]
            final_code = statuses[-1] if statuses else None
            retrans_count = sum(1 for m in call_msgs if m.is_retrans)

            dialog_type = "REGISTER" if "REGISTER" in methods_present else "INVITE_CALL"
            if dialog_type == "INVITE_CALL" and "INVITE" not in methods_present:
                dialog_type = "OTHER_SIP"

            invite_msgs = [m for m in call_msgs if m.is_request and m.method == "INVITE"]
            trying_msgs = [m for m in call_msgs if m.status_code == 100]
            ring_msgs = [m for m in call_msgs if m.status_code in (180, 183)]
            ok_200_msgs = [m for m in call_msgs if m.status_code == 200]
            ack_msgs = [m for m in call_msgs if m.is_request and m.method == "ACK"]
            bye_msgs = [m for m in call_msgs if m.is_request and m.method == "BYE"]
            cancel_msgs = [m for m in call_msgs if m.is_request and m.method == "CANCEL"]

            trying_ms: float | None = None
            ring_ms: float | None = None
            setup_ms: float | None = None
            ack_delay_ms: float | None = None
            answer_ts: float | None = None

            if invite_msgs:
                t0 = invite_msgs[0].ts_epoch
                if trying_msgs:
                    trying_ms = round(max(0.0, trying_msgs[0].ts_epoch - t0) * 1000.0, 2)
                if ring_msgs:
                    ring_ms = round(max(0.0, ring_msgs[0].ts_epoch - t0) * 1000.0, 2)
                if ok_200_msgs:
                    answer_ts = ok_200_msgs[0].ts_epoch
                    setup_ms = round(max(0.0, answer_ts - t0) * 1000.0, 2)
                    if ack_msgs:
                        ack_delay_ms = round(max(0.0, ack_msgs[0].ts_epoch - answer_ts) * 1000.0, 2)

            if dialog_type == "REGISTER":
                if 200 in statuses:
                    state = "REGISTERED"
                elif 403 in statuses or any(c >= 500 for c in statuses):
                    state = "REGISTER_FAILED"
                elif statuses and statuses[-1] in (401, 407):
                    state = "REGISTER_CHALLENGED"
                else:
                    state = "REGISTER_PENDING"
            elif ok_200_msgs and not ack_msgs and not bye_msgs:
                state = "NO_ACK"
            elif bye_msgs:
                state = "COMPLETED_BYE"
            elif ok_200_msgs:
                state = "ESTABLISHED"
            elif cancel_msgs:
                state = "CANCELLED"
            elif 408 in statuses:
                state = "CALL_TIMEOUT"
            elif any(c >= 400 for c in statuses):
                state = "CALL_REJECTED"
            elif invite_msgs and not statuses:
                state = "CALL_TIMEOUT"
            else:
                state = "IN_PROGRESS"

            dialogs.append(
                SipDialogRecord(
                    call_id=call_id,
                    dialog_type=dialog_type,
                    caller_uri=first_msg.from_hdr,
                    callee_uri=first_msg.to_hdr,
                    start_ts=first_msg.ts_epoch,
                    answer_ts=answer_ts,
                    end_ts=last_msg.ts_epoch,
                    state=state,
                    final_code=final_code,
                    setup_ms=setup_ms,
                    ring_ms=ring_ms,
                    trying_ms=trying_ms,
                    ack_delay_ms=ack_delay_ms,
                    msg_count=len(call_msgs),
                    retrans_count=retrans_count,
                    has_tls_warning=False,
                )
            )

        return dialogs
