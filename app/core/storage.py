"""Ephemeral session-scoped SQLite storage layer with zero WAL/journal retention."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable
import zlib


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS frames (
    frame_no INTEGER PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    proto TEXT NOT NULL,
    length INTEGER NOT NULL,
    info TEXT NOT NULL,
    call_id TEXT,
    ssrc INTEGER,
    tree_zlib BLOB
);

CREATE INDEX IF NOT EXISTS idx_frames_proto ON frames(proto);
CREATE INDEX IF NOT EXISTS idx_frames_ips ON frames(src_ip, dst_ip);
CREATE INDEX IF NOT EXISTS idx_frames_call_id ON frames(call_id);
CREATE INDEX IF NOT EXISTS idx_frames_ssrc ON frames(ssrc);

CREATE TABLE IF NOT EXISTS sip_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    frame_no INTEGER NOT NULL,
    ts_epoch REAL NOT NULL,
    src_ip TEXT NOT NULL DEFAULT '',
    src_port INTEGER,
    dst_ip TEXT NOT NULL DEFAULT '',
    dst_port INTEGER,
    is_request INTEGER NOT NULL,
    method TEXT,
    status_code INTEGER,
    reason TEXT,
    request_uri TEXT,
    call_id TEXT NOT NULL,
    from_hdr TEXT,
    from_tag TEXT,
    to_hdr TEXT,
    to_tag TEXT,
    via_branch TEXT,
    cseq_num INTEGER,
    cseq_method TEXT,
    contact TEXT,
    has_sdp INTEGER NOT NULL DEFAULT 0,
    sdp_json TEXT,
    is_retrans INTEGER NOT NULL DEFAULT 0,
    tx_delay_ms REAL,
    raw_headers TEXT
);

CREATE INDEX IF NOT EXISTS idx_sip_call_id ON sip_messages(call_id);
CREATE INDEX IF NOT EXISTS idx_sip_frame_no ON sip_messages(frame_no);

CREATE TABLE IF NOT EXISTS sip_dialogs (
    call_id TEXT PRIMARY KEY,
    dialog_type TEXT NOT NULL,
    caller_uri TEXT,
    callee_uri TEXT,
    start_ts REAL NOT NULL,
    answer_ts REAL,
    end_ts REAL NOT NULL,
    state TEXT NOT NULL,
    final_code INTEGER,
    setup_ms REAL,
    ring_ms REAL,
    trying_ms REAL,
    ack_delay_ms REAL,
    msg_count INTEGER NOT NULL DEFAULT 0,
    retrans_count INTEGER NOT NULL DEFAULT 0,
    has_tls_warning INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rtp_streams (
    stream_id TEXT PRIMARY KEY,
    call_id TEXT,
    sdp_correlated INTEGER NOT NULL DEFAULT 0,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    ssrc INTEGER NOT NULL,
    payload_type INTEGER NOT NULL,
    clock_rate_hz INTEGER,
    codec_name TEXT NOT NULL,
    is_srtp_suspected INTEGER NOT NULL DEFAULT 0,
    pkt_count INTEGER NOT NULL,
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    loss_count INTEGER NOT NULL,
    loss_pct REAL NOT NULL,
    ooo_count INTEGER NOT NULL,
    dup_count INTEGER NOT NULL,
    seq_gaps_json TEXT,
    mean_delta_ms REAL NOT NULL DEFAULT 0.0,
    max_delta_ms REAL NOT NULL,
    mean_jitter_ms REAL,
    max_jitter_ms REAL,
    timeseries_zlib BLOB
);

CREATE TABLE IF NOT EXISTS rtcp_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    frame_no INTEGER NOT NULL,
    ts_epoch REAL NOT NULL,
    sender_ssrc INTEGER,
    reported_ssrc INTEGER,
    pt_type INTEGER NOT NULL,
    fraction_lost INTEGER,
    cum_lost INTEGER,
    ext_high_seq INTEGER,
    jitter INTEGER
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    packet_numbers_json TEXT NOT NULL,
    timestamps_json TEXT NOT NULL,
    possible_causes_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    limitations TEXT NOT NULL
);
"""


@dataclass(slots=True)
class FrameRecord:
    frame_no: int
    ts_epoch: float
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    proto: str
    length: int
    info: str
    call_id: str | None = None
    ssrc: int | None = None
    tree_zlib: bytes | None = None


@dataclass(slots=True)
class SipMessageRecord:
    frame_no: int
    ts_epoch: float
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    is_request: bool
    method: str | None
    status_code: int | None
    reason: str | None
    request_uri: str | None
    call_id: str
    from_hdr: str | None = None
    from_tag: str | None = None
    to_hdr: str | None = None
    to_tag: str | None = None
    via_branch: str | None = None
    cseq_num: int | None = None
    cseq_method: str | None = None
    contact: str | None = None
    has_sdp: bool = False
    sdp_json: str | None = None
    is_retrans: bool = False
    tx_delay_ms: float | None = None
    raw_headers: str | None = None


@dataclass(slots=True)
class SipDialogRecord:
    call_id: str
    dialog_type: str
    caller_uri: str | None
    callee_uri: str | None
    start_ts: float
    answer_ts: float | None
    end_ts: float
    state: str
    final_code: int | None
    setup_ms: float | None
    ring_ms: float | None
    trying_ms: float | None
    ack_delay_ms: float | None
    msg_count: int
    retrans_count: int
    has_tls_warning: bool = False


@dataclass(slots=True)
class RtpStreamRecord:
    stream_id: str
    call_id: str | None
    sdp_correlated: bool
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ssrc: int
    payload_type: int
    clock_rate_hz: int | None
    codec_name: str
    is_srtp_suspected: bool
    pkt_count: int
    first_ts: float
    last_ts: float
    duration_sec: float
    loss_count: int
    loss_pct: float
    ooo_count: int
    dup_count: int
    seq_gaps_json: str
    mean_delta_ms: float
    max_delta_ms: float
    mean_jitter_ms: float | None
    max_jitter_ms: float | None
    timeseries_zlib: bytes | None = None


@dataclass(slots=True)
class RtcpReportRecord:
    frame_no: int
    ts_epoch: float
    sender_ssrc: int | None
    reported_ssrc: int | None
    pt_type: int
    fraction_lost: int | None
    cum_lost: int | None
    ext_high_seq: int | None
    jitter: int | None


def _escape_like(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally (use with ESCAPE '\\')."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@dataclass(slots=True)
class PacketFilterCriteria:
    """Parameterized filter model for safe SQLite querying in Packet Explorer."""

    protocol: str = ""
    ip_address: str = ""
    port: int | None = None
    search_text: str = ""
    call_id: str = ""

    def to_sql_where(self) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        proto = self.protocol.strip().upper()
        if proto:
            esc_proto = _escape_like(proto)
            clauses.append(
                "(UPPER(proto) = ? OR UPPER(proto) LIKE ? ESCAPE '\\' "
                "OR UPPER(proto) LIKE ? ESCAPE '\\' OR UPPER(proto) LIKE ? ESCAPE '\\')"
            )
            params.extend([proto, f"{esc_proto}/%", f"%/{esc_proto}", f"%/{esc_proto}/%"])

        ip_val = self.ip_address.strip()
        if ip_val:
            clauses.append("(src_ip LIKE ? ESCAPE '\\' OR dst_ip LIKE ? ESCAPE '\\')")
            like_ip = f"%{_escape_like(ip_val)}%"
            params.extend([like_ip, like_ip])

        if self.port is not None:
            clauses.append("(src_port = ? OR dst_port = ?)")
            params.extend([self.port, self.port])

        cid = self.call_id.strip()
        if cid:
            clauses.append("call_id = ?")
            params.append(cid)

        text = self.search_text.strip()
        if text:
            clauses.append(
                "(info LIKE ? ESCAPE '\\' OR proto LIKE ? ESCAPE '\\' "
                "OR src_ip LIKE ? ESCAPE '\\' OR dst_ip LIKE ? ESCAPE '\\' "
                "OR CAST(frame_no AS TEXT) = ?)"
            )
            like_txt = f"%{_escape_like(text)}%"
            params.extend([like_txt, like_txt, like_txt, like_txt, text])

        if not clauses:
            return "", []
        return "WHERE " + " AND ".join(clauses), params


def compress_packet_details(details: dict[str, Any]) -> bytes:
    """Compress non-payload packet layer details for expandable inspection."""
    raw = json.dumps(details, separators=(",", ":")).encode("utf-8")
    return zlib.compress(raw, level=6)


def decompress_packet_details(blob: bytes | None) -> dict[str, Any]:
    """Decompress stored packet layer tree dictionary."""
    if not blob:
        return {}
    try:
        raw = zlib.decompress(blob)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError):
        return {}


def compress_json_blob(payload: Any) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return zlib.compress(raw, level=6)


def decompress_json_blob(blob: bytes | None) -> Any:
    if not blob:
        return {}
    try:
        raw = zlib.decompress(blob)
        return json.loads(raw.decode("utf-8"))
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError):
        return {}


class SessionDatabase:
    """Fast, ephemeral SQLite repository scoped strictly to a single session."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: sqlite3.Connection | None = None

    def connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn

        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = OFF;")
        conn.execute("PRAGMA synchronous = OFF;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA cache_size = -64000;")
        conn.executescript(SCHEMA_SQL)
        self._conn = conn
        return conn

    def insert_frames_batch(self, frames: Iterable[FrameRecord]) -> int:
        conn = self.connect()
        rows = [
            (
                f.frame_no,
                f.ts_epoch,
                f.src_ip,
                f.src_port,
                f.dst_ip,
                f.dst_port,
                f.proto,
                f.length,
                f.info,
                f.call_id,
                f.ssrc,
                f.tree_zlib,
            )
            for f in frames
        ]
        if not rows:
            return 0
        with conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO frames (
                    frame_no, ts_epoch, src_ip, src_port, dst_ip, dst_port,
                    proto, length, info, call_id, ssrc, tree_zlib
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def replace_sip_analysis(
        self,
        messages: Iterable[SipMessageRecord],
        dialogs: Iterable[SipDialogRecord],
    ) -> None:
        conn = self.connect()
        msg_rows = [
            (
                m.frame_no,
                m.ts_epoch,
                m.src_ip,
                m.src_port,
                m.dst_ip,
                m.dst_port,
                1 if m.is_request else 0,
                m.method,
                m.status_code,
                m.reason,
                m.request_uri,
                m.call_id,
                m.from_hdr,
                m.from_tag,
                m.to_hdr,
                m.to_tag,
                m.via_branch,
                m.cseq_num,
                m.cseq_method,
                m.contact,
                1 if m.has_sdp else 0,
                m.sdp_json,
                1 if m.is_retrans else 0,
                m.tx_delay_ms,
                m.raw_headers,
            )
            for m in messages
        ]
        dlg_rows = [
            (
                d.call_id,
                d.dialog_type,
                d.caller_uri,
                d.callee_uri,
                d.start_ts,
                d.answer_ts,
                d.end_ts,
                d.state,
                d.final_code,
                d.setup_ms,
                d.ring_ms,
                d.trying_ms,
                d.ack_delay_ms,
                d.msg_count,
                d.retrans_count,
                1 if d.has_tls_warning else 0,
            )
            for d in dialogs
        ]
        with conn:
            conn.execute("DELETE FROM sip_messages;")
            conn.execute("DELETE FROM sip_dialogs;")
            if msg_rows:
                conn.executemany(
                    """
                    INSERT INTO sip_messages (
                        frame_no, ts_epoch, src_ip, src_port, dst_ip, dst_port,
                        is_request, method, status_code, reason, request_uri, call_id,
                        from_hdr, from_tag, to_hdr, to_tag, via_branch, cseq_num,
                        cseq_method, contact, has_sdp, sdp_json, is_retrans,
                        tx_delay_ms, raw_headers
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    msg_rows,
                )
            if dlg_rows:
                conn.executemany(
                    """
                    INSERT INTO sip_dialogs (
                        call_id, dialog_type, caller_uri, callee_uri, start_ts,
                        answer_ts, end_ts, state, final_code, setup_ms, ring_ms,
                        trying_ms, ack_delay_ms, msg_count, retrans_count, has_tls_warning
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    dlg_rows,
                )

    def fetch_sip_dialogs(self) -> list[sqlite3.Row]:
        conn = self.connect()
        return conn.execute(
            "SELECT * FROM sip_dialogs ORDER BY start_ts ASC"
        ).fetchall()

    def fetch_sip_messages_for_call(self, call_id: str) -> list[sqlite3.Row]:
        conn = self.connect()
        return conn.execute(
            "SELECT * FROM sip_messages WHERE call_id = ? ORDER BY ts_epoch ASC, frame_no ASC",
            (call_id,),
        ).fetchall()

    def get_sip_summary_counts(self) -> dict[str, int]:
        conn = self.connect()
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_dialogs,
                SUM(CASE WHEN state IN ('CALL_FAILED', 'CALL_REJECTED', 'CALL_TIMEOUT', 'REGISTER_FAILED', 'NO_ACK') THEN 1 ELSE 0 END) AS failed_dialogs,
                SUM(retrans_count) AS total_retrans,
                SUM(has_tls_warning) AS tls_warnings
            FROM sip_dialogs
            """
        ).fetchone()
        return {
            "total_dialogs": int(row["total_dialogs"] or 0) if row else 0,
            "failed_dialogs": int(row["failed_dialogs"] or 0) if row else 0,
            "total_retrans": int(row["total_retrans"] or 0) if row else 0,
            "tls_warnings": int(row["tls_warnings"] or 0) if row else 0,
        }

    def replace_rtp_analysis(
        self,
        streams: Iterable[RtpStreamRecord],
        rtcp_reports: Iterable[RtcpReportRecord],
    ) -> None:
        conn = self.connect()
        stream_rows = [
            (
                s.stream_id,
                s.call_id,
                1 if s.sdp_correlated else 0,
                s.src_ip,
                s.src_port,
                s.dst_ip,
                s.dst_port,
                s.ssrc,
                s.payload_type,
                s.clock_rate_hz,
                s.codec_name,
                1 if s.is_srtp_suspected else 0,
                s.pkt_count,
                s.first_ts,
                s.last_ts,
                s.duration_sec,
                s.loss_count,
                s.loss_pct,
                s.ooo_count,
                s.dup_count,
                s.seq_gaps_json,
                s.mean_delta_ms,
                s.max_delta_ms,
                s.mean_jitter_ms,
                s.max_jitter_ms,
                s.timeseries_zlib,
            )
            for s in streams
        ]
        rtcp_rows = [
            (
                r.frame_no,
                r.ts_epoch,
                r.sender_ssrc,
                r.reported_ssrc,
                r.pt_type,
                r.fraction_lost,
                r.cum_lost,
                r.ext_high_seq,
                r.jitter,
            )
            for r in rtcp_reports
        ]
        with conn:
            conn.execute("DELETE FROM rtp_streams;")
            conn.execute("DELETE FROM rtcp_reports;")
            if stream_rows:
                conn.executemany(
                    """
                    INSERT INTO rtp_streams (
                        stream_id, call_id, sdp_correlated, src_ip, src_port,
                        dst_ip, dst_port, ssrc, payload_type, clock_rate_hz,
                        codec_name, is_srtp_suspected, pkt_count, first_ts, last_ts,
                        duration_sec, loss_count, loss_pct, ooo_count, dup_count,
                        seq_gaps_json, mean_delta_ms, max_delta_ms, mean_jitter_ms,
                        max_jitter_ms, timeseries_zlib
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    stream_rows,
                )
            if rtcp_rows:
                conn.executemany(
                    """
                    INSERT INTO rtcp_reports (
                        frame_no, ts_epoch, sender_ssrc, reported_ssrc, pt_type,
                        fraction_lost, cum_lost, ext_high_seq, jitter
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rtcp_rows,
                )

    def fetch_rtp_streams(self) -> list[sqlite3.Row]:
        conn = self.connect()
        return conn.execute(
            "SELECT * FROM rtp_streams ORDER BY first_ts ASC, pkt_count DESC"
        ).fetchall()

    def fetch_rtcp_reports(self) -> list[sqlite3.Row]:
        conn = self.connect()
        return conn.execute(
            "SELECT * FROM rtcp_reports ORDER BY ts_epoch ASC, frame_no ASC"
        ).fetchall()

    def get_rtp_summary_counts(self) -> dict[str, int]:
        conn = self.connect()
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS stream_count,
                COALESCE(SUM(loss_count), 0) AS total_lost,
                COALESCE(SUM(is_srtp_suspected), 0) AS encrypted_streams,
                COALESCE(SUM(CASE WHEN loss_pct > 1.0 OR ooo_count > 0 OR dup_count > 0 OR max_jitter_ms > 30.0 THEN 1 ELSE 0 END), 0) AS degraded_streams
            FROM rtp_streams
            """
        ).fetchone()
        return {
            "stream_count": int(row["stream_count"] or 0) if row else 0,
            "total_lost": int(row["total_lost"] or 0) if row else 0,
            "encrypted_streams": int(row["encrypted_streams"] or 0) if row else 0,
            "degraded_streams": int(row["degraded_streams"] or 0) if row else 0,
        }

    def get_frame_count(self, criteria: PacketFilterCriteria | None = None) -> int:
        conn = self.connect()
        where_sql, params = criteria.to_sql_where() if criteria else ("", [])
        row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM frames {where_sql}",
            params,
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def get_first_timestamp(self) -> float | None:
        conn = self.connect()
        row = conn.execute("SELECT MIN(ts_epoch) AS min_ts FROM frames").fetchone()
        if row and row["min_ts"] is not None:
            return float(row["min_ts"])
        return None

    def fetch_frames_page(
        self,
        offset: int = 0,
        limit: int = 500,
        criteria: PacketFilterCriteria | None = None,
    ) -> list[sqlite3.Row]:
        conn = self.connect()
        where_sql, params = criteria.to_sql_where() if criteria else ("", [])
        cur = conn.execute(
            f"""
            SELECT frame_no, ts_epoch, src_ip, src_port, dst_ip, dst_port,
                   proto, length, info, call_id, ssrc
            FROM frames
            {where_sql}
            ORDER BY frame_no ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        )
        return cur.fetchall()

    def find_row_index_for_frame(
        self,
        frame_no: int,
        criteria: PacketFilterCriteria | None = None,
    ) -> int | None:
        conn = self.connect()
        where_sql, params = criteria.to_sql_where() if criteria else ("", [])
        exists_sql = (
            f"SELECT 1 FROM frames {where_sql} {'AND' if where_sql else 'WHERE'} frame_no = ?"
        )
        if conn.execute(exists_sql, [*params, frame_no]).fetchone() is None:
            return None

        rank_sql = (
            f"SELECT COUNT(*) AS idx FROM frames {where_sql} "
            f"{'AND' if where_sql else 'WHERE'} frame_no < ?"
        )
        row = conn.execute(rank_sql, [*params, frame_no]).fetchone()
        return int(row["idx"]) if row else 0

    def get_frame_details(self, frame_no: int) -> dict[str, Any]:
        conn = self.connect()
        row = conn.execute(
            "SELECT tree_zlib FROM frames WHERE frame_no = ?",
            (frame_no,),
        ).fetchone()
        if not row:
            return {}
        return decompress_packet_details(row["tree_zlib"])

    def get_distinct_protocols(self) -> list[str]:
        conn = self.connect()
        rows = conn.execute(
            "SELECT DISTINCT proto FROM frames ORDER BY proto ASC"
        ).fetchall()
        protos: set[str] = set()
        for r in rows:
            raw = str(r["proto"] or "").strip()
            if not raw:
                continue
            protos.add(raw)
            for token in raw.split("/"):
                clean = token.strip()
                if clean:
                    protos.add(clean)
        return sorted(protos)

    def get_capture_overview_stats(self) -> dict[str, Any]:
        conn = self.connect()
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_packets,
                COALESCE(SUM(length), 0) AS total_bytes,
                MIN(ts_epoch) AS first_ts,
                MAX(ts_epoch) AS last_ts,
                COUNT(DISTINCT CASE WHEN call_id IS NOT NULL AND call_id != '' THEN call_id END) AS distinct_call_ids,
                COUNT(DISTINCT CASE WHEN ssrc IS NOT NULL THEN ssrc END) AS distinct_ssrcs
            FROM frames
            """
        ).fetchone()

        proto_rows = conn.execute(
            "SELECT proto, COUNT(*) AS cnt FROM frames GROUP BY proto ORDER BY cnt DESC"
        ).fetchall()
        proto_counts = {str(r["proto"]): int(r["cnt"]) for r in proto_rows}

        total_pkts = int(row["total_packets"]) if row else 0
        first_ts = float(row["first_ts"]) if row and row["first_ts"] is not None else 0.0
        last_ts = float(row["last_ts"]) if row and row["last_ts"] is not None else 0.0
        duration = max(0.0, last_ts - first_ts) if total_pkts > 1 else 0.0

        return {
            "total_packets": total_pkts,
            "total_bytes": int(row["total_bytes"]) if row else 0,
            "duration_sec": duration,
            "sip_call_count": int(row["distinct_call_ids"]) if row else 0,
            "rtp_stream_count": int(row["distinct_ssrcs"]) if row else 0,
            "protocol_counts": proto_counts,
        }

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None
