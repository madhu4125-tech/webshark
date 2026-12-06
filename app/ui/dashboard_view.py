"""Desktop Dashboard module: capture KPIs, warnings, progress, and non-PII session history."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.analysers.packet_indexer import IndexingSummary


@dataclass(slots=True)
class InMemorySessionEntry:
    """Zero-retention safe summary (never stores file paths, IPs, or SIP URIs)."""

    started_utc_hms: str
    capture_format: str
    size_mb: float
    total_packets: int
    sip_calls: int
    rtp_streams: int
    elapsed_sec: float


class _KpiCard(QFrame):
    def __init__(self, title: str, initial_value: str = "0") -> None:
        super().__init__()
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setStyleSheet(
            "QFrame { background-color: #ffffff; border: 1px solid #d0d7de; border-radius: 6px; }"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        self.title_label = QLabel(title)
        self.title_label.setStyleSheet("color: #57606a; font-size: 12px; font-weight: 600; border: none;")
        self.value_label = QLabel(initial_value)
        self.value_label.setStyleSheet("color: #1f2328; font-size: 22px; font-weight: 700; border: none;")
        self.sub_label = QLabel("No active capture")
        self.sub_label.setStyleSheet("color: #6e7781; font-size: 11px; border: none;")

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.sub_label)

    def update_metric(self, value: str, subtitle: str) -> None:
        self.value_label.setText(value)
        self.sub_label.setText(subtitle)


class DashboardView(QWidget):
    """Primary landing dashboard for support engineers."""

    open_capture_requested = Signal()
    navigate_packets_requested = Signal()
    navigate_sip_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._recent_sessions: list[InMemorySessionEntry] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(16)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        heading = QLabel("Analysis Dashboard")
        heading.setStyleSheet("font-size: 20px; font-weight: 700; color: #1f2328;")
        sub = QLabel(
            "Offline PCAP/PCAPNG VoIP inspection. Original captures are read-only and never retained."
        )
        sub.setStyleSheet("color: #57606a; font-size: 12px;")
        title_box.addWidget(heading)
        title_box.addWidget(sub)

        self.open_btn = QPushButton("Open PCAP / PCAPNG...")
        self.open_btn.setMinimumHeight(36)
        self.open_btn.setStyleSheet(
            "QPushButton { background-color: #0969da; color: white; font-weight: 600; "
            "padding: 6px 16px; border-radius: 5px; }"
            "QPushButton:hover { background-color: #0550ae; }"
        )
        self.open_btn.clicked.connect(self.open_capture_requested.emit)

        self.view_packets_btn = QPushButton("Explore Packets ->")
        self.view_packets_btn.setMinimumHeight(36)
        self.view_packets_btn.setEnabled(False)
        self.view_packets_btn.clicked.connect(self.navigate_packets_requested.emit)

        self.view_sip_btn = QPushButton("SIP Call Flows ->")
        self.view_sip_btn.setMinimumHeight(36)
        self.view_sip_btn.setEnabled(False)
        self.view_sip_btn.clicked.connect(self.navigate_sip_requested.emit)

        header_row.addLayout(title_box, stretch=1)
        header_row.addWidget(self.open_btn)
        header_row.addWidget(self.view_packets_btn)
        header_row.addWidget(self.view_sip_btn)
        root.addLayout(header_row)

        self.progress_frame = QFrame()
        self.progress_frame.setStyleSheet(
            "QFrame { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; }"
        )
        prog_layout = QVBoxLayout(self.progress_frame)
        self.progress_status_label = QLabel("Idle — Ready to open capture.")
        self.progress_status_label.setStyleSheet("font-weight: 600; color: #1f2328; border: none;")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        prog_layout.addWidget(self.progress_status_label)
        prog_layout.addWidget(self.progress_bar)
        root.addWidget(self.progress_frame)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.card_packets = _KpiCard("Total Packets", "0")
        self.card_sip = _KpiCard("SIP Dialogs / Calls", "0")
        self.card_rtp = _KpiCard("RTP Media Streams", "0")
        self.card_failed = _KpiCard("Failed / Unack Calls", "0")
        self.card_warnings = _KpiCard("Retrans & Media Warnings", "0")
        self.card_protocols = _KpiCard("Top Protocols", "—")

        grid.addWidget(self.card_packets, 0, 0)
        grid.addWidget(self.card_sip, 0, 1)
        grid.addWidget(self.card_rtp, 0, 2)
        grid.addWidget(self.card_failed, 1, 0)
        grid.addWidget(self.card_warnings, 1, 1)
        grid.addWidget(self.card_protocols, 1, 2)
        root.addLayout(grid)

        lists_row = QHBoxLayout()
        lists_row.setSpacing(14)

        proto_box = QVBoxLayout()
        proto_lbl = QLabel("Protocol Distribution & Capture Warnings")
        proto_lbl.setStyleSheet("font-weight: 600; color: #1f2328;")
        self.breakdown_list = QListWidget()
        proto_box.addWidget(proto_lbl)
        proto_box.addWidget(self.breakdown_list)

        recent_box = QVBoxLayout()
        recent_hdr = QHBoxLayout()
        recent_lbl = QLabel("Recent Analysis Sessions (In-Memory Only, Non-PII)")
        recent_lbl.setStyleSheet("font-weight: 600; color: #1f2328;")
        self.clear_recent_btn = QPushButton("Clear History")
        self.clear_recent_btn.clicked.connect(self.clear_recent_sessions)
        recent_hdr.addWidget(recent_lbl, stretch=1)
        recent_hdr.addWidget(self.clear_recent_btn)
        self.recent_list = QListWidget()
        recent_box.addLayout(recent_hdr)
        recent_box.addWidget(self.recent_list)

        lists_row.addLayout(proto_box, stretch=1)
        lists_row.addLayout(recent_box, stretch=1)
        root.addLayout(lists_row, stretch=1)

        self.reset_active_metrics()

    def set_busy_state(self, busy: bool, status_text: str = "") -> None:
        self.open_btn.setEnabled(not busy)
        if busy:
            self.progress_bar.setRange(0, 0)
            self.progress_status_label.setText(status_text or "Processing capture...")
        else:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(100 if self.view_packets_btn.isEnabled() else 0)
            if status_text:
                self.progress_status_label.setText(status_text)

    def update_streaming_progress(self, packet_count: int) -> None:
        self.progress_status_label.setText(f"Pass 1: Indexed {packet_count:,} packets...")

    def populate_summary(
        self,
        summary: IndexingSummary,
        file_size_bytes: int,
        elapsed_sec: float,
        sip_dialogs_count: int | None = None,
        failed_calls: int = 0,
        retrans_count: int = 0,
        media_warnings: int = 0,
    ) -> None:
        size_mb = file_size_bytes / (1024 * 1024)
        effective_sip = sip_dialogs_count if sip_dialogs_count is not None else summary.sip_call_count

        self.card_packets.update_metric(
            f"{summary.total_packets:,}",
            f"{size_mb:.2f} MB | Span: {summary.duration_sec:.2f}s | Parsed in {elapsed_sec:.2f}s",
        )
        self.card_sip.update_metric(
            f"{effective_sip:,}",
            "Correlated SIP Call-IDs",
        )
        self.card_rtp.update_metric(
            f"{summary.rtp_stream_count:,}",
            "Distinct RTP SSRCs detected",
        )
        self.card_failed.update_metric(
            f"{failed_calls:,}",
            "Rejected, timed-out, or un-ACKed dialogs",
        )
        total_warns = media_warnings + len(summary.warnings) + retrans_count
        self.card_warnings.update_metric(
            f"{total_warns:,}",
            f"{retrans_count} SIP retrans | {len(summary.warnings)} parser warn",
        )

        top_protos = list(summary.protocol_counts.items())[:3]
        top_str = ", ".join(f"{p} ({c:,})" for p, c in top_protos) if top_protos else "None"
        self.card_protocols.update_metric(
            f"{len(summary.protocol_counts)}",
            top_str,
        )

        self.breakdown_list.clear()
        for proto, cnt in summary.protocol_counts.items():
            pct = (cnt / summary.total_packets * 100.0) if summary.total_packets else 0.0
            self.breakdown_list.addItem(f"{proto:<12}  {cnt:>10,} packets  ({pct:5.1f}%)")
        for warn in summary.warnings:
            self.breakdown_list.addItem(f"[TShark Warning] {warn}")

        self.view_packets_btn.setEnabled(summary.total_packets > 0)
        self.view_sip_btn.setEnabled(effective_sip > 0)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.progress_status_label.setText(
            f"Analysis ready — {summary.total_packets:,} packets & {effective_sip} SIP dialog(s) in {elapsed_sec:.2f}s."
        )

    def add_recent_session(self, entry: InMemorySessionEntry) -> None:
        self._recent_sessions.insert(0, entry)
        self._refresh_recent_list()

    def clear_recent_sessions(self) -> None:
        self._recent_sessions.clear()
        self._refresh_recent_list()

    def _refresh_recent_list(self) -> None:
        self.recent_list.clear()
        for item in self._recent_sessions:
            self.recent_list.addItem(
                f"[{item.started_utc_hms} UTC] {item.capture_format} | "
                f"{item.size_mb:.2f} MB | {item.total_packets:,} pkts | "
                f"SIP: {item.sip_calls} | RTP: {item.rtp_streams}"
            )

    def reset_active_metrics(self) -> None:
        self.card_packets.update_metric("0", "No active capture")
        self.card_sip.update_metric("0", "No active capture")
        self.card_rtp.update_metric("0", "No active capture")
        self.card_failed.update_metric("0", "No active capture")
        self.card_warnings.update_metric("0", "No active capture")
        self.card_protocols.update_metric("—", "No active capture")
        self.breakdown_list.clear()
        self.view_packets_btn.setEnabled(False)
        self.view_sip_btn.setEnabled(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_status_label.setText("Idle — Ready to open capture.")
        self.progress_status_label.setAlignment(Qt.AlignmentFlag.AlignLeft)
