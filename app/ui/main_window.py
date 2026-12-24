"""Main desktop window shell, navigation sidebar, session lifecycle, and settings."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import __app_name__, __version__
from app.config import AnalysisConfig
from app.core.session_manager import SessionWorkspace
from app.core.storage import SessionDatabase
from app.ui.dashboard_view import DashboardView, InMemorySessionEntry
from app.ui.packet_explorer import PacketExplorerView
from app.ui.rtp_media_view import RtpMediaView
from app.ui.sip_calls_view import SipCallsView
from app.ui.workers import CaptureAnalysisWorker, CompletedSessionResult


class _LimitsDialog(QDialog):
    """Configurable capture size and timeout dialog."""

    def __init__(self, config: AnalysisConfig, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Analysis Limits & Timeout")
        layout = QFormLayout(self)

        self.max_mb_spin = QSpinBox()
        self.max_mb_spin.setRange(1, 2048)
        self.max_mb_spin.setSuffix(" MB")
        self.max_mb_spin.setValue(max(1, config.max_capture_bytes // (1024 * 1024)))

        self.timeout_min_spin = QSpinBox()
        self.timeout_min_spin.setRange(1, 120)
        self.timeout_min_spin.setSuffix(" min")
        self.timeout_min_spin.setValue(max(1, config.processing_timeout_sec // 60))

        layout.addRow("Max Capture Size:", self.max_mb_spin)
        layout.addRow("Processing Timeout:", self.timeout_min_spin)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)


class _PlaceholderModuleView(QWidget):
    """Clean placeholder tabs for Phase 5 module."""

    def __init__(self, title: str, phase_note: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hdr = QLabel(title)
        hdr.setStyleSheet("font-size: 18px; font-weight: 700; color: #1f2328;")
        sub = QLabel(phase_note)
        sub.setStyleSheet("color: #57606a; font-size: 13px;")
        layout.addWidget(hdr, alignment=Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(sub, alignment=Qt.AlignmentFlag.AlignCenter)


class MainWindow(QMainWindow):
    """Standalone desktop shell managing one active zero-retention session at a time."""

    def __init__(
        self,
        config: AnalysisConfig | None = None,
        tshark_path: Path | None = None,
    ) -> None:
        super().__init__()
        self.config = config or AnalysisConfig()
        self.tshark_path = tshark_path

        self._active_workspace: SessionWorkspace | None = None
        self._active_db: SessionDatabase | None = None
        self._worker: CaptureAnalysisWorker | None = None
        self.last_error: str | None = None

        self._orphans_cleaned_on_boot = SessionWorkspace.cleanup_abandoned_sessions(
            temp_root=self.config.temp_root_override
        )

        self.setWindowTitle(f"{__app_name__} v{__version__} — Offline VoIP Capture Analyser")
        self.resize(1280, 800)
        self.setMinimumSize(1024, 720)
        self._build_shell()

    def _build_shell(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        topbar = QFrame()
        topbar.setStyleSheet(
            "QFrame { background-color: #24292f; color: #ffffff; border-bottom: 1px solid #1b1f24; }"
        )
        top_layout = QHBoxLayout(topbar)
        top_layout.setContentsMargins(16, 10, 16, 10)

        brand = QLabel(f"{__app_name__} v{__version__}")
        brand.setStyleSheet("font-size: 15px; font-weight: 700; color: #ffffff;")

        self.top_open_btn = QPushButton("Open Capture...")
        self.top_open_btn.clicked.connect(self.prompt_open_capture)

        self.cancel_btn = QPushButton("Cancel Analysis")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self.cancel_active_analysis)

        self.delete_btn = QPushButton("Delete Analysis")
        self.delete_btn.setEnabled(False)
        self.delete_btn.clicked.connect(self.delete_active_analysis)

        self.limits_btn = QPushButton("Limits...")
        self.limits_btn.clicked.connect(self._open_limits_dialog)

        offline_badge = QLabel("OFFLINE | ZERO-RETENTION")
        offline_badge.setStyleSheet(
            "background-color: #1f883d; color: white; font-size: 11px; "
            "font-weight: 700; padding: 4px 8px; border-radius: 4px;"
        )

        top_layout.addWidget(brand)
        top_layout.addSpacing(16)
        top_layout.addWidget(self.top_open_btn)
        top_layout.addWidget(self.cancel_btn)
        top_layout.addWidget(self.delete_btn)
        top_layout.addWidget(self.limits_btn)
        top_layout.addStretch(1)
        top_layout.addWidget(offline_badge)
        outer.addWidget(topbar)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        self.nav_list = QListWidget()
        self.nav_list.setFixedWidth(195)
        self.nav_list.setStyleSheet(
            "QListWidget { background-color: #f6f8fa; border-right: 1px solid #d0d7de; "
            "font-size: 13px; font-weight: 600; padding-top: 8px; }"
            "QListWidget::item { padding: 10px 14px; }"
            "QListWidget::item:selected { background-color: #0969da; color: white; }"
        )
        self.nav_list.addItems(
            [
                "1. Dashboard",
                "2. Packet Explorer",
                "3. SIP Calls & Flows",
                "4. RTP / RTCP Media",
                "5. Diagnostics",
                "6. Reports",
            ]
        )

        self.stack = QStackedWidget()
        self.dashboard_view = DashboardView()
        self.packet_explorer_view = PacketExplorerView()
        self.sip_calls_view = SipCallsView()
        self.rtp_media_view = RtpMediaView()
        self.diag_placeholder = _PlaceholderModuleView(
            "Deterministic VoIP Diagnostic Engine",
            "Scheduled for Phase 5 implementation.",
        )
        self.report_placeholder = _PlaceholderModuleView(
            "Local PDF, HTML & CSV Troubleshooting Reports",
            "Scheduled for Phase 5 implementation.",
        )

        self.stack.addWidget(self.dashboard_view)
        self.stack.addWidget(self.packet_explorer_view)
        self.stack.addWidget(self.sip_calls_view)
        self.stack.addWidget(self.rtp_media_view)
        self.stack.addWidget(self.diag_placeholder)
        self.stack.addWidget(self.report_placeholder)

        self.nav_list.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav_list.setCurrentRow(0)

        self.dashboard_view.open_capture_requested.connect(self.prompt_open_capture)
        self.dashboard_view.navigate_packets_requested.connect(
            lambda: self.nav_list.setCurrentRow(1)
        )
        self.dashboard_view.navigate_sip_requested.connect(
            lambda: self.nav_list.setCurrentRow(2)
        )
        self.sip_calls_view.jump_to_packet_requested.connect(self._jump_to_packet_in_explorer)

        body.addWidget(self.nav_list)
        body.addWidget(self.stack, stretch=1)
        outer.addLayout(body, stretch=1)

        boot_msg = "Ready — Zero-retention mode active."
        if self._orphans_cleaned_on_boot > 0:
            boot_msg += f" (Cleaned {self._orphans_cleaned_on_boot} abandoned temp session(s) on startup)."
        self.statusBar().showMessage(boot_msg)

    def _jump_to_packet_in_explorer(self, frame_no: int) -> None:
        self.nav_list.setCurrentRow(1)
        self.packet_explorer_view.navigate_to_packet_number(frame_no)

    def prompt_open_capture(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select Capture File (Read-Only)",
            "",
            "Packet Captures (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if selected:
            self.start_capture_analysis(Path(selected))

    def start_capture_analysis(self, capture_path: Path) -> None:
        if self._worker is not None and self._worker.isRunning():
            return

        self.delete_active_analysis(silent=True)

        self.top_open_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.delete_btn.setEnabled(False)
        self.dashboard_view.set_busy_state(True, "Starting offline packet analysis...")
        self.statusBar().showMessage("Analysing capture in background worker...")

        worker = CaptureAnalysisWorker(
            capture_path=capture_path,
            config=self.config,
            tshark_path=self.tshark_path,
        )
        worker.status_changed.connect(self._on_worker_status)
        worker.progress_updated.connect(self.dashboard_view.update_streaming_progress)
        worker.analysis_completed.connect(self._on_analysis_completed)
        worker.analysis_cancelled.connect(self._on_analysis_cancelled)
        worker.analysis_failed.connect(self._on_analysis_failed)
        self._worker = worker
        worker.start()

    def cancel_active_analysis(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self.cancel_btn.setEnabled(False)
            self.statusBar().showMessage("Cancelling TShark subprocess and cleaning temporary workspace...")
            self._worker.request_cancel()

    def delete_active_analysis(self, silent: bool = False) -> None:
        if self._worker is not None and self._worker.isRunning():
            return

        self.rtp_media_view.bind_session_database(None)
        self.sip_calls_view.bind_session_database(None)
        self.packet_explorer_view.bind_session_database(None)
        if self._active_db is not None:
            self._active_db.close()
            self._active_db = None
        if self._active_workspace is not None:
            self._active_workspace.destroy()
            self._active_workspace = None

        self.dashboard_view.reset_active_metrics()
        self.delete_btn.setEnabled(False)
        if not silent:
            self.statusBar().showMessage("Active analysis session deleted from temporary storage.")

    def _on_worker_status(self, message: str) -> None:
        self.dashboard_view.set_busy_state(True, message)
        self.statusBar().showMessage(message)

    def _on_analysis_completed(self, result: CompletedSessionResult) -> None:
        self._worker = None
        self._active_workspace = result.workspace
        self._active_db = result.database

        self.top_open_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.delete_btn.setEnabled(True)

        self.dashboard_view.set_busy_state(False)
        self.dashboard_view.populate_summary(
            summary=result.summary,
            file_size_bytes=result.file_size_bytes,
            elapsed_sec=result.elapsed_sec,
            sip_dialogs_count=result.sip_summary.total_dialogs,
            failed_calls=result.sip_summary.failed_dialogs,
            retrans_count=result.sip_summary.total_retrans,
            media_warnings=result.sip_summary.tls_warnings + result.rtp_summary.degraded_streams,
        )
        self.dashboard_view.add_recent_session(
            InMemorySessionEntry(
                started_utc_hms=datetime.now(tz=timezone.utc).strftime("%H:%M:%S"),
                capture_format=result.capture_format.value,
                size_mb=result.file_size_bytes / (1024 * 1024),
                total_packets=result.summary.total_packets,
                sip_calls=result.sip_summary.total_dialogs,
                rtp_streams=result.rtp_summary.stream_count,
                elapsed_sec=result.elapsed_sec,
            )
        )
        self.packet_explorer_view.bind_session_database(result.database)
        self.sip_calls_view.bind_session_database(result.database)
        self.rtp_media_view.bind_session_database(result.database)
        self.statusBar().showMessage(
            f"Loaded {result.summary.total_packets:,} packets, {result.sip_summary.total_dialogs} SIP dialogs "
            f"& {result.rtp_summary.stream_count} RTP streams in {result.elapsed_sec:.2f}s."
        )

    def _on_analysis_cancelled(self) -> None:
        self._worker = None
        self.top_open_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.dashboard_view.set_busy_state(False, "Analysis cancelled — zero temporary files retained.")
        self.statusBar().showMessage("Analysis cancelled and temporary workspace cleaned.")

    def _on_analysis_failed(self, error_msg: str) -> None:
        self._worker = None
        self.top_open_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.dashboard_view.set_busy_state(False, f"Analysis failed: {error_msg}")
        self.statusBar().showMessage("Analysis failed — temporary workspace cleaned.")
        self.last_error = error_msg
        # Non-blocking: a modal exec() here would freeze headless/CI runs forever.
        box = QMessageBox(
            QMessageBox.Icon.Critical,
            "Capture Analysis Error",
            error_msg,
            QMessageBox.StandardButton.Ok,
            self,
        )
        box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        box.open()

    def _open_limits_dialog(self) -> None:
        dlg = _LimitsDialog(self.config, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.config.max_capture_bytes = int(dlg.max_mb_spin.value()) * 1024 * 1024
            self.config.processing_timeout_sec = int(dlg.timeout_min_spin.value()) * 60
            self.statusBar().showMessage(
                f"Updated limits: Max {dlg.max_mb_spin.value()} MB, Timeout {dlg.timeout_min_spin.value()} min."
            )

    @property
    def active_workspace_dir(self) -> Path | None:
        return self._active_workspace.session_dir if self._active_workspace else None

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.request_cancel()
            if not self._worker.wait(10000):
                # Worker still running: don't tear down its workspace underneath it.
                # It cleans up after itself once TShark is killed.
                event.accept()
                return
            self._worker = None
        self.delete_active_analysis(silent=True)
        super().closeEvent(event)
