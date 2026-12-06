"""Background QThread worker for responsive, cancellable capture analysis."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import threading
import time

from PySide6.QtCore import QThread, Signal

from app.analysers.packet_indexer import IndexingSummary, PacketIndexer
from app.analysers.rtp_analyser import RtpAnalysisSummary, RtpAnalyser
from app.analysers.sip_analyser import SipAnalyser, SipAnalysisSummary
from app.config import AnalysisConfig
from app.core.pcap_validator import (
    CaptureFormat,
    CaptureValidationError,
    validate_capture_file,
)
from app.core.session_manager import SessionWorkspace
from app.core.storage import SessionDatabase
from app.core.tshark_runner import (
    TSharkCancelledError,
    TSharkExecutionError,
    TSharkRunner,
    TSharkTimeoutError,
)


@dataclass(slots=True)
class CompletedSessionResult:
    workspace: SessionWorkspace
    database: SessionDatabase
    capture_format: CaptureFormat
    file_size_bytes: int
    elapsed_sec: float
    summary: IndexingSummary
    sip_summary: SipAnalysisSummary
    rtp_summary: RtpAnalysisSummary


class CaptureAnalysisWorker(QThread):
    """Runs validation, Pass 1 indexing, Pass 2 SIP analysis, and Pass 3 RTP analysis."""

    status_changed = Signal(str)
    progress_updated = Signal(int)
    analysis_completed = Signal(object)
    analysis_cancelled = Signal()
    analysis_failed = Signal(str)

    def __init__(
        self,
        capture_path: Path,
        config: AnalysisConfig,
        tshark_path: Path | None = None,
    ) -> None:
        super().__init__()
        self.capture_path = capture_path
        self.config = config
        self.tshark_path = tshark_path
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        started = time.monotonic()
        workspace: SessionWorkspace | None = None
        database: SessionDatabase | None = None

        try:
            self.status_changed.emit("Validating capture file header and size limits...")
            validated = validate_capture_file(
                self.capture_path,
                max_size_bytes=self.config.max_capture_bytes,
            )

            workspace = SessionWorkspace(temp_root=self.config.temp_root_override)
            workspace.initialize()
            database = SessionDatabase(workspace.sqlite_path)
            database.connect()

            runner = TSharkRunner(
                ws_empty_config_dir=workspace.ws_empty_config_dir,
                tshark_path=self.tshark_path,
                timeout_sec=float(self.config.processing_timeout_sec),
                max_memory_bytes=self.config.tshark_max_memory_bytes,
            )

            self.status_changed.emit("Pass 1/3: Indexing packets via offline TShark...")
            indexer = PacketIndexer(runner=runner, db=database)
            summary = indexer.index_capture(
                capture_path=validated.path,
                cancel_event=self._cancel_event,
                progress_callback=self.progress_updated.emit,
            )

            self.status_changed.emit("Pass 2/3: Correlating SIP transactions, dialogs & SDP...")
            sip_analyser = SipAnalyser(runner=runner, db=database)
            sip_summary = sip_analyser.analyse_capture(
                capture_path=validated.path,
                cancel_event=self._cancel_event,
            )

            self.status_changed.emit("Pass 3/3: Analysing RTP streams, jitter, sequence & RTCP...")
            rtp_analyser = RtpAnalyser(runner=runner, db=database)
            rtp_summary = rtp_analyser.analyse_capture(
                capture_path=validated.path,
                cancel_event=self._cancel_event,
            )

            elapsed = max(0.001, time.monotonic() - started)
            result = CompletedSessionResult(
                workspace=workspace,
                database=database,
                capture_format=validated.capture_format,
                file_size_bytes=validated.file_size_bytes,
                elapsed_sec=elapsed,
                summary=summary,
                sip_summary=sip_summary,
                rtp_summary=rtp_summary,
            )
            self.analysis_completed.emit(result)

        except TSharkCancelledError:
            if database is not None:
                database.close()
            if workspace is not None:
                workspace.destroy()
            self.analysis_cancelled.emit()

        except (
            CaptureValidationError,
            TSharkTimeoutError,
            TSharkExecutionError,
            FileNotFoundError,
            OSError,
            ValueError,
        ) as exc:
            if database is not None:
                database.close()
            if workspace is not None:
                workspace.destroy()
            self.analysis_failed.emit(str(exc))

        except Exception as exc:
            if database is not None:
                database.close()
            if workspace is not None:
                workspace.destroy()
            self.analysis_failed.emit(f"Unexpected analysis failure: {exc}")
