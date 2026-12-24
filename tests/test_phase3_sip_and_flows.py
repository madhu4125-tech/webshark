"""Phase 3 verification suite: SIP/SDP dissection, correlation, ladder view, and navigation."""

from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, IP, UDP, Raw, wrpcap

from app.analysers.packet_indexer import PacketIndexer
from app.analysers.sip_analyser import SipAnalyser
from app.config import AnalysisConfig
from app.core.session_manager import SessionWorkspace
from app.core.storage import SessionDatabase
from app.core.tshark_runner import TSharkRunner
from app.ui.main_window import MainWindow


def _sip_packet(src_ip: str, dst_ip: str, payload: str, sport: int = 5060, dport: int = 5060):
    return (
        Ether()
        / IP(src=src_ip, dst=dst_ip)
        / UDP(sport=sport, dport=dport)
        / Raw(load=payload.encode("utf-8"))
    )


def test_sip_successful_call_retransmissions_and_missing_ack(tmp_path: Path) -> None:
    ws = SessionWorkspace(temp_root=tmp_path)
    ws.initialize()
    db = SessionDatabase(ws.sqlite_path)
    try:
        caller = "192.0.2.10"
        callee = "192.0.2.20"

        call1_id = "call-success-001@192.0.2.10"
        invite_1 = (
            f"INVITE sip:bob@{callee} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 1 INVITE\r\n"
            f"Content-Type: application/sdp\r\n"
            f"Content-Length: 92\r\n\r\n"
            f"v=0\r\no=alice 1 1 IN IP4 {caller}\r\ns=-\r\nc=IN IP4 {caller}\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n"
        )
        trying_1 = (
            f"SIP/2.0 100 Trying\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        ringing_1 = (
            f"SIP/2.0 180 Ringing\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>;tag=r1\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        ok_1 = (
            f"SIP/2.0 200 OK\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>;tag=r1\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 1 INVITE\r\n"
            f"Content-Type: application/sdp\r\n"
            f"Content-Length: 90\r\n\r\n"
            f"v=0\r\no=bob 2 2 IN IP4 {callee}\r\ns=-\r\nc=IN IP4 {callee}\r\nt=0 0\r\nm=audio 22000 RTP/AVP 0\r\n"
        )
        ack_1 = (
            f"ACK sip:bob@{callee} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-ack\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>;tag=r1\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
        )
        bye_1 = (
            f"BYE sip:bob@{callee} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-bye\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>;tag=r1\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
        )
        bye_ok_1 = (
            f"SIP/2.0 200 OK\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c1-bye\r\n"
            f"From: <sip:alice@{caller}>;tag=t1\r\n"
            f"To: <sip:bob@{callee}>;tag=r1\r\n"
            f"Call-ID: {call1_id}\r\n"
            f"CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
        )

        call2_id = "call-noack-002@192.0.2.10"
        invite_2 = (
            f"INVITE sip:carol@{callee} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c2-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t2\r\n"
            f"To: <sip:carol@{callee}>\r\n"
            f"Call-ID: {call2_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        ok_2 = (
            f"SIP/2.0 200 OK\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c2-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t2\r\n"
            f"To: <sip:carol@{callee}>;tag=r2\r\n"
            f"Call-ID: {call2_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )

        call3_id = "call-403-003@192.0.2.10"
        invite_3 = (
            f"INVITE sip:blocked@{callee} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c3-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t3\r\n"
            f"To: <sip:blocked@{callee}>\r\n"
            f"Call-ID: {call3_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        resp_403 = (
            f"SIP/2.0 403 Forbidden\r\n"
            f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-c3-inv\r\n"
            f"From: <sip:alice@{caller}>;tag=t3\r\n"
            f"To: <sip:blocked@{callee}>;tag=r3\r\n"
            f"Call-ID: {call3_id}\r\n"
            f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
        )

        pkts = [
            _sip_packet(caller, callee, invite_1),
            _sip_packet(callee, caller, trying_1),
            _sip_packet(callee, caller, ringing_1),
            _sip_packet(callee, caller, ok_1),
            _sip_packet(caller, callee, ack_1),
            _sip_packet(caller, callee, bye_1),
            _sip_packet(callee, caller, bye_ok_1),
            _sip_packet(caller, callee, invite_2),
            _sip_packet(caller, callee, invite_2),
            _sip_packet(callee, caller, ok_2),
            _sip_packet(caller, callee, invite_3),
            _sip_packet(callee, caller, resp_403),
        ]

        pcap_file = tmp_path / "sip_scenarios.pcap"
        wrpcap(str(pcap_file), pkts)

        runner = TSharkRunner(ws_empty_config_dir=ws.ws_empty_config_dir)
        PacketIndexer(runner=runner, db=db).index_capture(pcap_file)
        sip_summary = SipAnalyser(runner=runner, db=db).analyse_capture(pcap_file)

        assert sip_summary.total_dialogs == 3
        assert sip_summary.failed_dialogs == 2
        assert sip_summary.total_retrans >= 1

        dialogs_by_id = {str(r["call_id"]): r for r in db.fetch_sip_dialogs()}
        assert dialogs_by_id[call1_id]["state"] == "COMPLETED_BYE"
        assert dialogs_by_id[call1_id]["setup_ms"] is not None
        assert dialogs_by_id[call2_id]["state"] == "NO_ACK"
        assert dialogs_by_id[call3_id]["state"] == "CALL_REJECTED"
        assert int(dialogs_by_id[call3_id]["final_code"]) == 403

        call1_msgs = db.fetch_sip_messages_for_call(call1_id)
        assert any(bool(m["has_sdp"]) for m in call1_msgs)
    finally:
        db.close()
        ws.destroy()


def test_sip_ladder_view_and_jump_to_packet(qtbot, tmp_path: Path) -> None:
    caller = "198.51.100.10"
    callee = "198.51.100.20"
    cid = "ladder-nav-test@198.51.100.10"
    inv = (
        f"INVITE sip:user@{callee} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-ladder1\r\n"
        f"From: <sip:u1@{caller}>;tag=a1\r\n"
        f"To: <sip:user@{callee}>\r\n"
        f"Call-ID: {cid}\r\n"
        f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    busy_486 = (
        f"SIP/2.0 486 Busy Here\r\n"
        f"Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK-ladder1\r\n"
        f"From: <sip:u1@{caller}>;tag=a1\r\n"
        f"To: <sip:user@{callee}>;tag=b1\r\n"
        f"Call-ID: {cid}\r\n"
        f"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
    pcap_file = tmp_path / "ladder.pcap"
    wrpcap(str(pcap_file), [_sip_packet(caller, callee, inv), _sip_packet(callee, caller, busy_486)])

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

    window.nav_list.setCurrentRow(2)
    assert window.sip_calls_view.dialogs_table.rowCount() == 1
    assert len(window.sip_calls_view._arrow_items) == 2

    window.sip_calls_view._select_message_by_frame(2)
    window.sip_calls_view.jump_btn.click()
    assert window.nav_list.currentRow() == 1
    assert window.packet_explorer_view.packet_table.currentIndex().row() == 1

    window.close()
