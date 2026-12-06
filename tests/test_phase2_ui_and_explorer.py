"""Phase 2 verification suite: PacketIndexer, virtualized Packet Explorer, and MainWindow."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct

from scapy.all import Ether, IP, UDP, Raw, wrpcap, wrpcapng

from app.analysers.packet_indexer import PacketIndexer
from app.config import AnalysisConfig
from app.core.session_manager import SessionWorkspace
from app.core.storage import PacketFilterCriteria, SessionDatabase
from app.core.tshark_runner import TSharkRunner
from app.ui.main_window import MainWindow


def _create_mixed_voip_capture(pcap_path: Path) -> bytes:
    """Build synthetic SIP + RTP capture and return SHA-256 hash."""
    invite = (
        b"INVITE sip:bob@198.51.100.20 SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK-p2-01\r\n"
        b"From: <sip:alice@198.51.100.10>;tag=1001\r\n"
        b"To: <sip:bob@198.51.100.20>\r\n"
        b"Call-ID: phase2-call-abc@198.51.100.10\r\n"
        b"CSeq: 1 INVITE\r\n"
        b"Content-Type: application/sdp\r\n"
        b"Content-Length: 115\r\n\r\n"
        b"v=0\r\n"
        b"o=alice 2890844526 2890844526 IN IP4 198.51.100.10\r\n"
        b"s=-\r\n"
        b"c=IN IP4 198.51.100.10\r\n"
        b"t=0 0\r\n"
        b"m=audio 16000 RTP/AVP 0\r\n"
    )
    ok_200 = (
        b"SIP/2.0 200 OK\r\n"
        b"Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK-p2-01\r\n"
        b"From: <sip:alice@198.51.100.10>;tag=1001\r\n"
        b"To: <sip:bob@198.51.100.20>;tag=2002\r\n"
        b"Call-ID: phase2-call-abc@198.51.100.10\r\n"
        b"CSeq: 1 INVITE\r\n"
        b"Content-Type: application/sdp\r\n"
        b"Content-Length: 115\r\n\r\n"
        b"v=0\r\n"
        b"o=bob 2890844527 2890844527 IN IP4 198.51.100.20\r\n"
        b"s=-\r\n"
        b"c=IN IP4 198.51.100.20\r\n"
        b"t=0 0\r\n"
        b"m=audio 18000 RTP/AVP 0\r\n"
    )

    pkts = [
        Ether() / IP(src="198.51.100.10", dst="198.51.100.20") / UDP(sport=5060, dport=5060) / Raw(invite),
        Ether() / IP(src="198.51.100.20", dst="198.51.100.10") / UDP(sport=5060, dport=5060) / Raw(ok_200),
    ]

    for seq in range(1, 16):
        rtp_hdr = struct.pack("!BBHII", 0x80, 0, seq, seq * 160, 0x11223344)
        rtp_payload = b"\xff" * 160
        pkts.append(
            Ether()
            / IP(src="198.51.100.10", dst="198.51.100.20")
            / UDP(sport=16000, dport=18000)
            / Raw(rtp_hdr + rtp_payload)
        )

    wrpcap(str(pcap_path), pkts)
    return hashlib.sha256(pcap_path.read_bytes()).digest()


def test_packet_indexer_populates_sqlite_and_strips_media_payload(tmp_path: Path) -> None:
    ws = SessionWorkspace(temp_root=tmp_path)
    ws.initialize()
    db = SessionDatabase(ws.sqlite_path)
    try:
        pcap_file = tmp_path / "voip_mixed.pcap"
        orig_hash = _create_mixed_voip_capture(pcap_file)

        runner = TSharkRunner(ws_empty_config_dir=ws.ws_empty_config_dir)
        indexer = PacketIndexer(runner=runner, db=db)
        summary = indexer.index_capture(pcap_file)

        assert summary.total_packets == 17
        assert summary.sip_call_count == 1
        assert summary.rtp_stream_count == 1
        assert hashlib.sha256(pcap_file.read_bytes()).digest() == orig_hash

        sip_count = db.get_frame_count(PacketFilterCriteria(protocol="SIP"))
        rtp_count = db.get_frame_count(PacketFilterCriteria(protocol="RTP"))
        assert sip_count == 2
        assert rtp_count == 15

        rtp_details = db.get_frame_details(3)
        assert "RTP Media Header (Payload Stripped)" in rtp_details
        assert "0x11223344" in rtp_details["RTP Media Header (Payload Stripped)"]["SSRC"]
    finally:
        db.close()
        ws.destroy()


def test_multi_interface_pcapng_indexing(tmp_path: Path) -> None:
    ws = SessionWorkspace(temp_root=tmp_path)
    ws.initialize()
    db = SessionDatabase(ws.sqlite_path)
    try:
        ng_file = tmp_path / "multi_iface.pcapng"
        p1 = Ether() / IP(src="10.10.1.1", dst="10.10.1.2") / UDP(sport=5060, dport=5060) / Raw(
            b"OPTIONS sip:ping@10.10.1.2 SIP/2.0\r\nCall-ID: ng-1\r\n\r\n"
        )
        p2 = Ether() / IP(src="10.20.2.1", dst="10.20.2.2") / UDP(sport=5060, dport=5060) / Raw(
            b"OPTIONS sip:ping@10.20.2.2 SIP/2.0\r\nCall-ID: ng-2\r\n\r\n"
        )
        wrpcapng(str(ng_file), [p1, p2])

        runner = TSharkRunner(ws_empty_config_dir=ws.ws_empty_config_dir)
        summary = PacketIndexer(runner=runner, db=db).index_capture(ng_file)
        assert summary.total_packets == 2
        assert summary.sip_call_count == 2
    finally:
        db.close()
        ws.destroy()


def test_desktop_main_window_packet_explorer_and_delete_analysis(
    qtbot, tmp_path: Path
) -> None:
    pcap_file = tmp_path / "gui_session.pcap"
    _create_mixed_voip_capture(pcap_file)

    cfg = AnalysisConfig(temp_root_override=tmp_path)
    window = MainWindow(config=cfg)
    qtbot.addWidget(window)
    window.show()

    window.start_capture_analysis(pcap_file)
    qtbot.waitUntil(
        lambda: window.delete_btn.isEnabled() or window.last_error is not None,
        timeout=60000,
    )
    assert window.last_error is None, f"Analysis failed: {window.last_error}"

    session_dir = window.active_workspace_dir
    assert session_dir is not None and session_dir.exists()

    explorer = window.packet_explorer_view
    assert explorer.table_model.rowCount() == 17

    explorer.port_input.setText("18000")
    matched = explorer.apply_ui_filters()
    assert matched == 15

    assert explorer.navigate_to_packet_number(1) is True
    assert explorer.table_model.rowCount() == 17
    assert explorer.details_tree.topLevelItemCount() >= 4

    recent_text = window.dashboard_view.recent_list.item(0).text()
    assert "gui_session.pcap" not in recent_text
    assert "198.51.100" not in recent_text

    window.delete_active_analysis()
    assert not session_dir.exists()
    assert explorer.table_model.rowCount() == 0
    window.close()
