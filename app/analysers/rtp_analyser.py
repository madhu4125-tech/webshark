"""RFC 3550 RTP & RTCP analyser: sequence rollover, loss vs. OOO/dup, jitter, SDP & SRTP."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import json
from pathlib import Path
import threading
from typing import Any

from app.core.storage import (
    RtcpReportRecord,
    RtpStreamRecord,
    SessionDatabase,
    compress_json_blob,
)
from app.core.tshark_runner import TSharkRunner

STATIC_PT_CODECS: dict[int, tuple[str, int]] = {
    0: ("PCMU (G.711 u-law)", 8000),
    3: ("GSM 6.10", 8000),
    4: ("G723", 8000),
    8: ("PCMA (G.711 A-law)", 8000),
    9: ("G722", 8000),
    15: ("G728", 8000),
    18: ("G729", 8000),
}

MAX_DROPOUT = 3000
MAX_MISORDER = 100
SLIDING_SEQ_WINDOW = 2048


@dataclass(slots=True)
class RtpAnalysisSummary:
    stream_count: int
    total_lost: int
    encrypted_streams: int
    degraded_streams: int


def _parse_int_or_none(raw: str) -> int | None:
    s = raw.strip()
    if not s:
        return None
    first = s.split(",")[0].strip()
    try:
        return int(first, 0)
    except ValueError:
        return None


def _parse_float_or_none(raw: str) -> float | None:
    s = raw.strip()
    if not s:
        return None
    first = s.split(",")[0].strip()
    try:
        return float(first)
    except ValueError:
        return None


def _parse_codec_string(codec_spec: str, pt: int) -> tuple[str, int | None]:
    """Parse SDP rtpmap strings like 'opus/48000/2' or 'PCMU/8000'."""
    parts = [p.strip() for p in codec_spec.split("/") if p.strip()]
    if not parts:
        if pt in STATIC_PT_CODECS:
            return STATIC_PT_CODECS[pt]
        return f"Dynamic PT {pt}", None

    enc = parts[0].upper()
    clock: int | None = None
    if len(parts) >= 2:
        try:
            clock = int(parts[1])
        except ValueError:
            clock = None

    if enc == "G722" and clock == 16000:
        clock = 8000

    label = f"{enc} ({clock} Hz)" if clock else enc
    return label, clock


class RtpAnalyser:
    """Analyses RTP streams and RTCP reports using controlled TShark field extraction."""

    RTP_FIELDS: tuple[str, ...] = (
        "frame.number",
        "frame.time_epoch",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "udp.srcport",
        "udp.dstport",
        "rtp.ssrc",
        "rtp.seq",
        "rtp.timestamp",
        "rtp.p_type",
        "rtp.marker",
        "rtcp.pt",
        "rtcp.ssrc.identifier",
        "rtcp.ssrc.fraction",
        "rtcp.ssrc.cum_lost",
        "rtcp.ssrc.ext_high_seq",
        "rtcp.ssrc.jitter",
        "rtcp.senderssrc",
    )

    def __init__(self, runner: TSharkRunner, db: SessionDatabase) -> None:
        self.runner = runner
        self.db = db

    def analyse_capture(
        self,
        capture_path: Path,
        cancel_event: threading.Event | None = None,
    ) -> RtpAnalysisSummary:
        sdp_map = self._load_sdp_correlations()

        args = [
            "-Y",
            "rtp || rtcp",
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ]
        for field in self.RTP_FIELDS:
            args.extend(["-e", field])

        per_stream_rows: dict[tuple[str, int, str, int, int], list[dict[str, Any]]] = defaultdict(list)
        rtcp_records: list[RtcpReportRecord] = []

        for line in self.runner.stream_lines(
            capture_path=capture_path,
            controlled_args=args,
            cancel_event=cancel_event,
        ):
            if not line:
                continue
            cols = line.split("\t")
            if len(cols) < len(self.RTP_FIELDS):
                cols.extend([""] * (len(self.RTP_FIELDS) - len(cols)))

            frame_no = _parse_int_or_none(cols[0])
            ts_epoch = _parse_float_or_none(cols[1])
            if frame_no is None or ts_epoch is None:
                continue

            src_ip = (cols[2].strip() or cols[3].strip() or "—").split(",")[0]
            dst_ip = (cols[4].strip() or cols[5].strip() or "—").split(",")[0]
            sport = _parse_int_or_none(cols[6]) or 0
            dport = _parse_int_or_none(cols[7]) or 0

            ssrc = _parse_int_or_none(cols[8])
            seq = _parse_int_or_none(cols[9])
            rtp_ts = _parse_int_or_none(cols[10])
            pt = _parse_int_or_none(cols[11])
            marker = _parse_int_or_none(cols[12]) or 0

            rtcp_pt = _parse_int_or_none(cols[13])
            rtcp_ssrc = _parse_int_or_none(cols[14])
            rtcp_frac = _parse_int_or_none(cols[15])
            rtcp_cum_lost = _parse_int_or_none(cols[16])
            rtcp_ext_seq = _parse_int_or_none(cols[17])
            rtcp_jitter = _parse_int_or_none(cols[18])
            rtcp_sender_ssrc = _parse_int_or_none(cols[19])

            if ssrc is not None and seq is not None and rtp_ts is not None and pt is not None:
                key = (src_ip, sport, dst_ip, dport, ssrc)
                per_stream_rows[key].append(
                    {
                        "frame_no": frame_no,
                        "ts_epoch": ts_epoch,
                        "seq": seq & 0xFFFF,
                        "rtp_ts": rtp_ts & 0xFFFFFFFF,
                        "pt": pt,
                        "marker": marker,
                    }
                )

            if rtcp_pt is not None or rtcp_frac is not None or rtcp_jitter is not None:
                rtcp_records.append(
                    RtcpReportRecord(
                        frame_no=frame_no,
                        ts_epoch=ts_epoch,
                        sender_ssrc=rtcp_sender_ssrc if rtcp_sender_ssrc is not None else ssrc,
                        reported_ssrc=rtcp_ssrc,
                        pt_type=rtcp_pt or 201,
                        fraction_lost=rtcp_frac,
                        cum_lost=rtcp_cum_lost,
                        ext_high_seq=rtcp_ext_seq,
                        jitter=rtcp_jitter,
                    )
                )

        streams: list[RtpStreamRecord] = []
        for (src_ip, sport, dst_ip, dport, ssrc), pkts in per_stream_rows.items():
            rec = self._compute_stream_metrics(
                src_ip=src_ip,
                sport=sport,
                dst_ip=dst_ip,
                dport=dport,
                ssrc=ssrc,
                pkts=pkts,
                sdp_map=sdp_map,
            )
            streams.append(rec)

        self.db.replace_rtp_analysis(streams, rtcp_records)

        total_lost = sum(s.loss_count for s in streams)
        encrypted_cnt = sum(1 for s in streams if s.is_srtp_suspected)
        degraded_cnt = sum(
            1
            for s in streams
            if s.loss_pct > 1.0
            or s.ooo_count > 0
            or s.dup_count > 0
            or (s.max_jitter_ms is not None and s.max_jitter_ms > 30.0)
        )
        return RtpAnalysisSummary(
            stream_count=len(streams),
            total_lost=total_lost,
            encrypted_streams=encrypted_cnt,
            degraded_streams=degraded_cnt,
        )

    def _load_sdp_correlations(self) -> dict[tuple[str, int], dict[str, Any]]:
        """Map (media_ip, media_port) from parsed SIP SDP messages to call_id & codec metadata."""
        conn = self.db.connect()
        rows = conn.execute(
            "SELECT call_id, sdp_json FROM sip_messages WHERE has_sdp = 1 AND sdp_json IS NOT NULL"
        ).fetchall()
        mapping: dict[tuple[str, int], dict[str, Any]] = {}
        for r in rows:
            call_id = str(r["call_id"])
            try:
                sdp = json.loads(str(r["sdp_json"]))
            except json.JSONDecodeError:
                continue
            if not isinstance(sdp, dict):
                continue
            sess_ip = str(sdp.get("session_conn_ip") or "")
            has_enc = bool(sdp.get("has_encryption"))
            for m in sdp.get("media") or []:
                if not isinstance(m, dict):
                    continue
                port = int(m.get("port") or 0)
                ip_addr = str(m.get("conn_ip") or sess_ip or "")
                codec_map: dict[int, str] = {}
                for c_str in m.get("codecs") or []:
                    if ":" in str(c_str):
                        head, tail = str(c_str).split(":", 1)
                        if head.isdigit():
                            codec_map[int(head)] = tail
                if port > 0:
                    mapping[(ip_addr, port)] = {
                        "call_id": call_id,
                        "encrypted": has_enc or bool(m.get("encrypted")),
                        "codecs": codec_map,
                    }
                    if ip_addr:
                        mapping[("", port)] = mapping[(ip_addr, port)]
        return mapping

    def _compute_stream_metrics(
        self,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        ssrc: int,
        pkts: list[dict[str, Any]],
        sdp_map: dict[tuple[str, int], dict[str, Any]],
    ) -> RtpStreamRecord:
        pkts.sort(key=lambda p: (p["ts_epoch"], p["frame_no"]))
        first_ts = float(pkts[0]["ts_epoch"])
        last_ts = float(pkts[-1]["ts_epoch"])
        duration_sec = max(0.0, last_ts - first_ts)
        pkt_count = len(pkts)
        dominant_pt = int(Counter(int(p["pt"]) for p in pkts).most_common(1)[0][0])

        sdp_info = (
            sdp_map.get((dst_ip, dport))
            or sdp_map.get((src_ip, sport))
            or sdp_map.get(("", dport))
        )
        call_id = sdp_info["call_id"] if sdp_info else None
        sdp_correlated = sdp_info is not None
        is_srtp = bool(sdp_info["encrypted"]) if sdp_info else False

        codec_label, clock_rate = _parse_codec_string(
            (sdp_info or {}).get("codecs", {}).get(dominant_pt, ""),
            dominant_pt,
        )

        highest_seq: int | None = None
        ext_highest = 0  # extended (cycle-aware) highest sequence number
        missing_seqs: set[int] = set()  # extended sequence numbers
        seen_recent: deque[int] = deque(maxlen=SLIDING_SEQ_WINDOW)
        seen_set: set[int] = set()

        ooo_count = 0
        dup_count = 0
        seq_gaps: list[dict[str, Any]] = []

        deltas_ms: list[float] = []
        jitter_samples_ms: list[float] = []
        jitter_calc_units: float = 0.0

        prev_ts: float | None = None
        prev_rtp_ts: int | None = None

        rel_times: list[float] = []
        delta_series_ms: list[float] = []
        jitter_series_ms: list[float] = []

        for p in pkts:
            seq = int(p["seq"])
            ts = float(p["ts_epoch"])
            rtp_ts = int(p["rtp_ts"])
            marker = int(p["marker"])
            f_no = int(p["frame_no"])

            rel_times.append(round(ts - first_ts, 6))

            if prev_ts is not None:
                d_ms = max(0.0, (ts - prev_ts) * 1000.0)
                deltas_ms.append(d_ms)
                delta_series_ms.append(round(d_ms, 3))

                if clock_rate and clock_rate > 0 and prev_rtp_ts is not None and marker == 0:
                    ts_diff = (rtp_ts - prev_rtp_ts) & 0xFFFFFFFF
                    if 0 < ts_diff < 0x80000000:
                        arrival_diff_units = (ts - prev_ts) * clock_rate
                        d_jitter = abs(arrival_diff_units - ts_diff)
                        jitter_calc_units = jitter_calc_units + (d_jitter - jitter_calc_units) / 16.0
                        j_ms = (jitter_calc_units / clock_rate) * 1000.0
                        jitter_samples_ms.append(j_ms)
                        jitter_series_ms.append(round(j_ms, 3))
                    else:
                        jitter_series_ms.append(
                            round((jitter_calc_units / clock_rate) * 1000.0, 3)
                            if clock_rate
                            else 0.0
                        )
                else:
                    jitter_series_ms.append(0.0)
            else:
                delta_series_ms.append(0.0)
                jitter_series_ms.append(0.0)

            prev_ts = ts
            prev_rtp_ts = rtp_ts

            if highest_seq is None:
                highest_seq = seq
                seen_recent.append(seq)
                seen_set.add(seq)
                continue

            if seq in seen_set:
                dup_count += 1
                continue

            diff = (seq - highest_seq) & 0xFFFF
            if diff == 0:
                dup_count += 1
            elif diff < MAX_DROPOUT:
                if diff > 1:
                    gap_missing = [(highest_seq + offset) & 0xFFFF for offset in range(1, diff)]
                    missing_seqs.update(ext_highest + offset for offset in range(1, diff))
                    seq_gaps.append(
                        {
                            "frame_no": f_no,
                            "expected_start": (highest_seq + 1) & 0xFFFF,
                            "received_seq": seq,
                            "missing_count": len(gap_missing),
                        }
                    )
                highest_seq = seq
                ext_highest += diff
            elif diff > (65536 - MAX_MISORDER):
                ooo_count += 1
                missing_seqs.discard(ext_highest - (65536 - diff))
            else:
                highest_seq = seq
                ext_highest += diff

            if len(seen_recent) >= SLIDING_SEQ_WINDOW:
                evicted = seen_recent.popleft()
                seen_set.discard(evicted)
            seen_recent.append(seq)
            seen_set.add(seq)

        loss_count = len(missing_seqs)
        expected_total = pkt_count + loss_count
        loss_pct = round((loss_count / expected_total) * 100.0, 3) if expected_total > 0 else 0.0
        mean_delta_ms = round(sum(deltas_ms) / len(deltas_ms), 3) if deltas_ms else 0.0
        max_delta_ms = round(max(deltas_ms), 3) if deltas_ms else 0.0

        mean_jitter_ms = (
            round(sum(jitter_samples_ms) / len(jitter_samples_ms), 3)
            if jitter_samples_ms
            else None
        )
        max_jitter_ms = (
            round(max(jitter_samples_ms), 3)
            if jitter_samples_ms
            else None
        )

        stream_id = f"{src_ip}:{sport}->{dst_ip}:{dport}:0x{ssrc:08x}"
        ts_blob = compress_json_blob(
            {
                "t": rel_times,
                "delta_ms": delta_series_ms,
                "jitter_ms": jitter_series_ms,
            }
        )

        return RtpStreamRecord(
            stream_id=stream_id,
            call_id=call_id,
            sdp_correlated=sdp_correlated,
            src_ip=src_ip,
            src_port=sport,
            dst_ip=dst_ip,
            dst_port=dport,
            ssrc=ssrc,
            payload_type=dominant_pt,
            clock_rate_hz=clock_rate,
            codec_name=codec_label,
            is_srtp_suspected=is_srtp,
            pkt_count=pkt_count,
            first_ts=first_ts,
            last_ts=last_ts,
            duration_sec=round(duration_sec, 4),
            loss_count=loss_count,
            loss_pct=loss_pct,
            ooo_count=ooo_count,
            dup_count=dup_count,
            seq_gaps_json=json.dumps(seq_gaps),
            mean_delta_ms=mean_delta_ms,
            max_delta_ms=max_delta_ms,
            mean_jitter_ms=mean_jitter_ms,
            max_jitter_ms=max_jitter_ms,
            timeseries_zlib=ts_blob,
        )
