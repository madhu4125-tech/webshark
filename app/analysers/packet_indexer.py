"""Streaming Pass 1 packet reader and SQLite batch indexer."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Any

from app.core.storage import FrameRecord, SessionDatabase, compress_packet_details
from app.core.tshark_runner import TSharkRunner

BATCH_INSERT_SIZE = 1000


def _parse_optional_int(raw: str) -> int | None:
    val = raw.strip()
    if not val:
        return None
    first = val.split(",")[0].strip()
    try:
        return int(first, 0)
    except ValueError:
        return None


@dataclass(slots=True)
class IndexingSummary:
    total_packets: int
    total_bytes: int
    duration_sec: float
    sip_call_count: int
    rtp_stream_count: int
    protocol_counts: dict[str, int]
    warnings: list[str]


class PacketIndexer:
    """Streams Pass 1 TSV output from TShark into ephemeral SQLite without RAM bloat."""

    def __init__(self, runner: TSharkRunner, db: SessionDatabase) -> None:
        self.runner = runner
        self.db = db

    def index_capture(
        self,
        capture_path: Path,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[int], None] | None = None,
    ) -> IndexingSummary:
        warnings: list[str] = []
        batch: list[FrameRecord] = []
        processed = 0

        def _capture_warning(msg: str) -> None:
            if len(warnings) < 25:
                warnings.append(msg)

        args = self.runner.build_pass1_args()
        for line in self.runner.stream_lines(
            capture_path=capture_path,
            controlled_args=args,
            cancel_event=cancel_event,
            on_stderr_warning=_capture_warning,
        ):
            if not line:
                continue
            record = self._parse_tsv_line(line)
            if record is None:
                continue

            batch.append(record)
            processed += 1

            if len(batch) >= BATCH_INSERT_SIZE:
                self.db.insert_frames_batch(batch)
                batch.clear()
                if progress_callback is not None:
                    progress_callback(processed)

        if batch:
            self.db.insert_frames_batch(batch)
            batch.clear()
            if progress_callback is not None:
                progress_callback(processed)

        stats = self.db.get_capture_overview_stats()
        return IndexingSummary(
            total_packets=stats["total_packets"],
            total_bytes=stats["total_bytes"],
            duration_sec=stats["duration_sec"],
            sip_call_count=stats["sip_call_count"],
            rtp_stream_count=stats["rtp_stream_count"],
            protocol_counts=stats["protocol_counts"],
            warnings=warnings,
        )

    @staticmethod
    def _parse_tsv_line(line: str) -> FrameRecord | None:
        cols = line.split("\t")
        if len(cols) < 20:
            cols.extend([""] * (20 - len(cols)))

        frame_no = _parse_optional_int(cols[0])
        if frame_no is None:
            return None

        try:
            ts_epoch = float(cols[1].strip() or "0.0")
        except ValueError:
            ts_epoch = 0.0

        ipv4_src, ipv6_src = cols[2].strip(), cols[3].strip()
        ipv4_dst, ipv6_dst = cols[4].strip(), cols[5].strip()
        src_ip = ipv4_src or ipv6_src or "—"
        dst_ip = ipv4_dst or ipv6_dst or "—"

        udp_sport, tcp_sport = _parse_optional_int(cols[6]), _parse_optional_int(cols[7])
        udp_dport, tcp_dport = _parse_optional_int(cols[8]), _parse_optional_int(cols[9])
        src_port = udp_sport if udp_sport is not None else tcp_sport
        dst_port = udp_dport if udp_dport is not None else tcp_dport
        transport = "UDP" if udp_sport is not None else ("TCP" if tcp_sport is not None else "Other/L2-L3")

        proto = cols[10].strip() or "UNKNOWN"
        length = _parse_optional_int(cols[11]) or 0
        info = cols[12].strip()
        call_id = cols[13].strip() or None
        ssrc = _parse_optional_int(cols[14])
        rtp_seq = _parse_optional_int(cols[15])
        rtp_ts = _parse_optional_int(cols[16])
        rtp_pt = _parse_optional_int(cols[17])
        rtp_marker = cols[18].strip()
        rtcp_pt = _parse_optional_int(cols[19])

        utc_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat()

        layers: dict[str, Any] = {
            "Frame": {
                "Frame Number": frame_no,
                "Arrival Time (UTC)": utc_iso,
                "Epoch Timestamp": f"{ts_epoch:.6f}",
                "Frame Length (bytes)": length,
                "Detected Protocol": proto,
            },
            "Network Layer": {
                "Network Family": "IPv6" if ipv6_src and not ipv4_src else ("IPv4" if ipv4_src else "Non-IP"),
                "Source Address": src_ip,
                "Destination Address": dst_ip,
            },
            "Transport Layer": {
                "Transport Protocol": transport,
                "Source Port": src_port if src_port is not None else "N/A",
                "Destination Port": dst_port if dst_port is not None else "N/A",
            },
            "Protocol Summary": {
                "Protocol": proto,
                "Information": info,
            },
        }

        if call_id:
            layers["SIP Signalling Metadata"] = {
                "Call-ID": call_id,
                "Summary": info,
            }

        if ssrc is not None:
            layers["RTP Media Header (Payload Stripped)"] = {
                "SSRC": f"0x{ssrc:08X} ({ssrc})",
                "Sequence Number": rtp_seq if rtp_seq is not None else "N/A",
                "RTP Timestamp": rtp_ts if rtp_ts is not None else "N/A",
                "Payload Type": rtp_pt if rtp_pt is not None else "N/A",
                "Marker Bit": rtp_marker or "0",
            }
        elif rtcp_pt is not None:
            layers["RTCP Control Header"] = {
                "Packet Type": rtcp_pt,
                "Summary": info,
            }

        return FrameRecord(
            frame_no=frame_no,
            ts_epoch=ts_epoch,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            proto=proto,
            length=length,
            info=info,
            call_id=call_id,
            ssrc=ssrc,
            tree_zlib=compress_packet_details(layers),
        )
