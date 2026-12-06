"""Phase 1 verification suite: validator, zero-retention session lifecycle, SQLite, and TShark."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
import time

import pytest
from scapy.all import Ether, IP, UDP, Raw, wrpcap, wrpcapng

from app.core.pcap_validator import (
    CaptureFormat,
    CaptureValidationError,
    validate_capture_file,
)
from app.core.session_manager import LOCKFILE_NAME, SessionWorkspace
from app.core.storage import FrameRecord, SessionDatabase
from app.core.tshark_runner import (
    TSharkCancelledError,
    TSharkExecutionError,
    TSharkRunner,
)


def _build_synthetic_sip_pcap(target_path: Path, count: int = 10) -> bytes:
    """Create a small synthetic SIP UDP capture and return its SHA-256 digest."""
    sip_payload = (
        b"OPTIONS sip:callee@192.0.2.20 SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds\r\n"
        b"From: <sip:caller@192.0.2.10>;tag=1928301774\r\n"
        b"To: <sip:callee@192.0.2.20>\r\n"
        b"Call-ID: synth-test-call-001@192.0.2.10\r\n"
        b"CSeq: 63104 OPTIONS\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    pkts = [
        Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / UDP(sport=5060, dport=5060) / Raw(load=sip_payload)
        for _ in range(count)
    ]
    wrpcap(str(target_path), pkts)
    return hashlib.sha256(target_path.read_bytes()).digest()


def test_validator_accepts_pcap_and_pcapng_without_modifying_source(tmp_path: Path) -> None:
    pcap_file = tmp_path / "valid.pcap"
    original_hash = _build_synthetic_sip_pcap(pcap_file, count=3)

    res_pcap = validate_capture_file(pcap_file, max_size_bytes=10 * 1024 * 1024)
    assert res_pcap.capture_format in (CaptureFormat.PCAP_USEC_LE, CaptureFormat.PCAP_USEC_BE)
    assert hashlib.sha256(pcap_file.read_bytes()).digest() == original_hash

    pcapng_file = tmp_path / "valid.pcapng"
    pkt = Ether() / IP(src="198.51.100.1", dst="198.51.100.2") / UDP(sport=5060, dport=5060) / Raw(b"PING")
    wrpcapng(str(pcapng_file), [pkt])

    res_ng = validate_capture_file(pcapng_file, max_size_bytes=10 * 1024 * 1024)
    assert res_ng.capture_format == CaptureFormat.PCAPNG


def test_validator_rejects_empty_oversized_and_corrupt_files(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.pcap"
    empty_file.write_bytes(b"")
    with pytest.raises(CaptureValidationError, match="empty"):
        validate_capture_file(empty_file, max_size_bytes=1024)

    garbage_file = tmp_path / "corrupt.pcap"
    garbage_file.write_bytes(b"NOT_A_VALID_PCAP_HEADER_AT_ALL_1234567890")
    with pytest.raises(CaptureValidationError, match="Unsupported or corrupt"):
        validate_capture_file(garbage_file, max_size_bytes=1024 * 1024)

    valid_file = tmp_path / "oversized.pcap"
    _build_synthetic_sip_pcap(valid_file, count=20)
    with pytest.raises(CaptureValidationError, match="exceeds configured limit"):
        validate_capture_file(valid_file, max_size_bytes=100)


def test_zero_retention_lifecycle_and_orphan_crash_sweep(tmp_path: Path) -> None:
    orphan_dir = tmp_path / "WebShark_Session_deadbeef0001"
    orphan_dir.mkdir()
    (orphan_dir / LOCKFILE_NAME).write_text(json.dumps({"pid": 99999999}), encoding="utf-8")
    (orphan_dir / "session.db").write_bytes(b"simulated leftover sqlite content")

    active_ws = SessionWorkspace(temp_root=tmp_path)
    active_ws.initialize()

    cleaned = SessionWorkspace.cleanup_abandoned_sessions(temp_root=tmp_path)
    assert cleaned == 1
    assert not orphan_dir.exists()
    assert active_ws.session_dir.exists()

    db = SessionDatabase(active_ws.sqlite_path)
    inserted = db.insert_frames_batch(
        [
            FrameRecord(
                frame_no=1,
                ts_epoch=1700000000.125,
                src_ip="192.0.2.10",
                src_port=5060,
                dst_ip="192.0.2.20",
                dst_port=5060,
                proto="SIP",
                length=340,
                info="Request: OPTIONS sip:callee@192.0.2.20",
                call_id="synth-test-call-001@192.0.2.10",
            )
        ]
    )
    assert inserted == 1
    assert db.get_frame_count() == 1
    assert not (active_ws.session_dir / "session.db-wal").exists()
    assert not (active_ws.session_dir / "session.db-journal").exists()

    db.close()
    assert active_ws.destroy() is True
    assert not active_ws.session_dir.exists()


def test_tshark_runner_decodes_sip_and_handles_corrupt_and_cancel(tmp_path: Path) -> None:
    ws = SessionWorkspace(temp_root=tmp_path)
    ws.initialize()
    try:
        pcap_path = tmp_path / "sip_test.pcap"
        orig_digest = _build_synthetic_sip_pcap(pcap_path, count=25)

        runner = TSharkRunner(ws_empty_config_dir=ws.ws_empty_config_dir, timeout_sec=30.0)
        lines = list(runner.stream_lines(pcap_path, runner.build_pass1_args()))
        assert len(lines) == 25
        first_cols = lines[0].split("\t")
        assert first_cols[0] == "1"
        assert "192.0.2.10" in first_cols[2]
        assert "SIP" in first_cols[10]
        assert "synth-test-call-001@192.0.2.10" in first_cols[13]

        assert hashlib.sha256(pcap_path.read_bytes()).digest() == orig_digest

        large_pcap = tmp_path / "cancel_target.pcap"
        _build_synthetic_sip_pcap(large_pcap, count=1500)
        cancel_ev = threading.Event()

        def _trigger_cancel() -> None:
            time.sleep(0.02)
            cancel_ev.set()

        cancel_ev.set()
        with pytest.raises(TSharkCancelledError):
            list(runner.stream_lines(large_pcap, runner.build_pass1_args(), cancel_event=cancel_ev))

        corrupt_pcap = tmp_path / "truncated_packet.pcap"
        corrupt_pcap.write_bytes(pcap_path.read_bytes()[:40])
        with pytest.raises(TSharkExecutionError):
            list(runner.stream_lines(corrupt_pcap, runner.build_pass1_args()))
    finally:
        ws.destroy()
