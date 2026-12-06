"""Phase 4 verification suite: RTP sequence gaps, OOO/dup, rollover, jitter, SDP & SRTP."""

from __future__ import annotations

from pathlib import Path
import struct

from scapy.all import Ether, IP, UDP, Raw, wrpcap

from app.analysers.packet_indexer import PacketIndexer
from app.analysers.rtp_analyser import RtpAnalyser
from app.analysers.sip_analyser import SipAnalyser
from app.config import AnalysisConfig
from app.core.session_manager import SessionWorkspace
from app.core.storage import SessionDatabase
from app.core.tshark_runner import TSharkRunner
from app.ui.main_window import MainWindow


def _rtp_pkt(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    ssrc: int,
    seq: int,
    ts: int,
    pt: int = 0,
    marker: int = 0,
):
    v_p_x_cc = (2 << 6) | (1 if marker else 0)
    hdr = struct.pack("!BBHII", v_p_x_cc, pt & 0x7F, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc & 0xFFFFFFFF)
    payload = b"\x7f" * 160
    return Ether() / IP(src=src_ip, dst=dst_ip) / UDP(sport=sport, dport=dport) / Raw(hdr + payload)


def test_rtp_sequence_gaps_ooo_dup_rollover_and_sdp_correlation(tmp_path: Path) -> None:
    ws = SessionWorkspace(temp_root=tmp_path)
    ws.initialize()
    db = SessionDatabase(ws.sqlite_path)
    try:
        src = "192.0.2.10"
        dst = "192.0.2.20"
        sdp_invite = (
            f"INVITE sip:bob@{dst} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {src}:5060;branch=z9hG4bK-rtp1\r\n"
            f"From: <sip:alice@{src}>;tag=t1\r\nTo: <sip:bob@{dst}>\r\n"
            f"Call-ID: rtp-test-call-01\r\nCSeq: 1 INVITE\r\n"
            f"Content-Type: application/sdp\r\nContent-Length: 92\r\n\r\n"
            f"v=0\r\no=alice 1 1 IN IP4 {src}\r\ns=-\r\nc=IN IP4 {dst}\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
        )
        pkts = [
            Ether() / IP(src=src, dst=dst) / UDP(sport=5060, dport=5060) / Raw(sdp_invite.encode("utf-8"))
        ]

        seqs = [65535, 0, 1, 4, 5, 5, 7, 6, 8, 9]
        base_time = 1700000100.0
        for idx, s in enumerate(seqs):
            p = _rtp_pkt(
                src_ip=src,
                dst_ip=dst,
                sport=20000,
                dport=30000,
                ssrc=0xCAFEBABE,
                seq=s,
                ts=(idx + 1) * 160,
                pt=0,
            )
            p.time = base_time + idx * 0.020
            pkts.append(p)

        pcap_file = tmp_path / "rtp_seq_test.pcap"
        wrpcap(str(pcap_file), pkts)

        runner = TSharkRunner(ws_empty_config_dir=ws.ws_empty_config_dir)
        PacketIndexer(runner=runner, db=db).index_capture(pcap_file)
        SipAnalyser(runner=runner, db=db).analyse_capture(pcap_file)
        rtp_summary = RtpAnalyser(runner=runner, db=db).analyse_capture(pcap_file)

        assert rtp_summary.stream_count == 1
        assert rtp_summary.total_lost == 2

        streams = db.fetch_rtp_streams()
        assert len(streams) == 1
        st = streams[0]
        assert int(st["ssrc"]) == 0xCAFEBABE
        sip_dbg = [
            (r["call_id"], r["has_sdp"], r["sdp_json"])
            for r in db.connect().execute("SELECT call_id, has_sdp, sdp_json FROM sip_messages")
        ]
        raw_json = "\n".join(
            runner.stream_lines(
                pcap_file, ["-Y", "sip", "-T", "json", "--no-duplicate-keys"]
            )
        )
        assert str(st["call_id"]) == "rtp-test-call-01", (
            f"stored SIP/SDP: {sip_dbg}\nRAWJSON>>>{raw_json[:5000]}<<<"
        )
        assert int(st["loss_count"]) == 2
        assert int(st["dup_count"]) >= 1
        assert int(st["ooo_count"]) >= 1
        assert "PCMU" in str(st["codec_name"])
    finally:
        db.close()
        ws.destroy()


def test_rtp_jitter_and_srtp_flag_in_ui(qtbot, tmp_path: Path) -> None:
    src = "198.51.100.5"
    dst = "198.51.100.6"
    srtp_invite = (
        f"INVITE sip:secure@{dst} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {src}:5060;branch=z9hG4bK-srtp1\r\n"
        f"From: <sip:u@{src}>;tag=s1\r\nTo: <sip:secure@{dst}>\r\n"
        f"Call-ID: srtp-call-01\r\nCSeq: 1 INVITE\r\n"
        f"Content-Type: application/sdp\r\nContent-Length: 120\r\n\r\n"
        f"v=0\r\no=u 1 1 IN IP4 {src}\r\ns=-\r\nc=IN IP4 {dst}\r\nt=0 0\r\n"
        f"m=audio 40000 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA==\r\n"
    )
    pkts = [
        Ether() / IP(src=src, dst=dst) / UDP(sport=5060, dport=5060) / Raw(srtp_invite.encode("utf-8"))
    ]

    t_cursor = 1700000200.0
    delays = [0.005, 0.065, 0.005, 0.065, 0.005, 0.065, 0.005, 0.065]
    for i, d in enumerate(delays):
        t_cursor += d
        p = _rtp_pkt(
            src_ip=src,
            dst_ip=dst,
            sport=31000,
            dport=40000,
            ssrc=0x778899AA,
            seq=100 + i,
            ts=(i + 1) * 160,
            pt=0,
        )
        p.time = t_cursor
        pkts.append(p)

    pcap_file = tmp_path / "rtp_jitter_srtp.pcap"
    wrpcap(str(pcap_file), pkts)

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

    streams = window._active_db.fetch_rtp_streams()
    assert len(streams) == 1
    assert float(streams[0]["max_jitter_ms"]) > 10.0
    assert bool(streams[0]["is_srtp_suspected"]) is True

    window.nav_list.setCurrentRow(3)
    assert window.rtp_media_view.streams_table.rowCount() == 1
    assert "SRTP" in window.rtp_media_view.streams_table.item(0, 11).text()

    window.close()
