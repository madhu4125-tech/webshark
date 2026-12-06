"""Controlled, offline-isolated TShark subprocess runner with Win32 Job Objects."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from app.config import resolve_tshark_executable


class TSharkExecutionError(RuntimeError):
    """Raised when TShark fails or returns an unexpected error."""


class TSharkCancelledError(RuntimeError):
    """Raised when an active TShark job is cancelled by the user."""


class TSharkTimeoutError(TimeoutError):
    """Raised when TShark exceeds the configured processing timeout."""


class _Win32JobGuard:
    """Assigns child process to a Windows Job Object (kill-on-close + memory cap + single proc)."""

    def __init__(self, max_memory_bytes: int) -> None:
        self._max_memory_bytes = max_memory_bytes
        self._job_handle: int | None = None

    def attach(self, proc: subprocess.Popen[str]) -> None:
        if sys.platform != "win32":
            return

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD
        ]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

        JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        info.BasicLimitInformation.ActiveProcessLimit = 1
        info.ProcessMemoryLimit = self._max_memory_bytes

        ok = kernel32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(job)
            return

        proc_handle = kernel32.OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, proc.pid
        )
        if proc_handle:
            try:
                kernel32.AssignProcessToJobObject(job, proc_handle)
                self._job_handle = job
            finally:
                kernel32.CloseHandle(proc_handle)
        else:
            kernel32.CloseHandle(job)

    def close(self) -> None:
        if sys.platform == "win32" and self._job_handle:
            closer = ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle
            closer.argtypes = [ctypes.c_void_p]
            closer(self._job_handle)
            self._job_handle = None


class TSharkRunner:
    """Executes TShark safely with fixed argument templates and zero shell interpolation."""

    PASS1_FIELDS: tuple[str, ...] = (
        "frame.number",
        "frame.time_epoch",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "udp.srcport",
        "tcp.srcport",
        "udp.dstport",
        "tcp.dstport",
        "_ws.col.Protocol",
        "frame.len",
        "_ws.col.Info",
        "sip.Call-ID",
        "rtp.ssrc",
        "rtp.seq",
        "rtp.timestamp",
        "rtp.p_type",
        "rtp.marker",
        "rtcp.pt",
    )

    def __init__(
        self,
        ws_empty_config_dir: Path,
        tshark_path: Path | None = None,
        timeout_sec: float = 600.0,
        max_memory_bytes: int = 2500 * 1024 * 1024,
    ) -> None:
        self.tshark_path = resolve_tshark_executable(tshark_path)
        self.ws_empty_config_dir = ws_empty_config_dir.resolve()
        self.timeout_sec = timeout_sec
        self.max_memory_bytes = max_memory_bytes

    def _build_isolated_env(self) -> dict[str, str]:
        """Force TShark to ignore host Wireshark profiles/plugins and run UTF-8 clean."""
        env: dict[str, str] = {}
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH"):
            if key in os.environ:
                env[key] = os.environ[key]

        tshark_dir = self.tshark_path.parent
        env["WIRESHARK_CONFIG_DIR"] = str(self.ws_empty_config_dir)
        if (tshark_dir / "plugins").is_dir():
            env["WIRESHARK_DATA_DIR"] = str(tshark_dir)
            env["WIRESHARK_PLUGIN_DIR"] = str(tshark_dir / "plugins")
        env["LANG"] = "C.UTF-8"
        return env

    def stream_lines(
        self,
        capture_path: Path,
        controlled_args: list[str],
        cancel_event: threading.Event | None = None,
        on_stderr_warning: Callable[[str], None] | None = None,
    ) -> Iterator[str]:
        """Stream stdout lines from TShark with timeout, cancellation, and Job Object guard."""
        cmd = [
            str(self.tshark_path),
            "-n",  # Strictly disable network name/port/DNS resolution
            "-r",
            str(capture_path.resolve()),
            *controlled_args,
        ]

        creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        job_guard = _Win32JobGuard(self.max_memory_bytes)
        stderr_chunks: list[str] = []

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            env=self._build_isolated_env(),
            creationflags=creation_flags,
        )
        job_guard.attach(proc)

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            for err_line in proc.stderr:
                stripped = err_line.strip()
                if stripped:
                    stderr_chunks.append(stripped)
                    if on_stderr_warning is not None:
                        on_stderr_warning(stripped)

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_thread.start()

        start_monotonic = time.monotonic()
        timed_out = False
        cancelled = False

        def _watchdog() -> None:
            nonlocal timed_out, cancelled
            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    proc.kill()
                    return
                if (time.monotonic() - start_monotonic) > self.timeout_sec:
                    timed_out = True
                    proc.kill()
                    return
                time.sleep(0.05)

        watchdog_thread = threading.Thread(target=_watchdog, daemon=True)
        watchdog_thread.start()

        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    proc.kill()
                    break
                yield line.rstrip("\r\n")

            proc.wait(timeout=5.0)
            stderr_thread.join(timeout=2.0)

            if cancelled:
                raise TSharkCancelledError("Analysis cancelled by user.")
            if timed_out:
                raise TSharkTimeoutError(
                    f"TShark exceeded processing timeout ({self.timeout_sec:.1f}s)."
                )
            if proc.returncode != 0:
                detail = "; ".join(stderr_chunks[-3:]) or f"exit code {proc.returncode}"
                raise TSharkExecutionError(f"TShark failed to decode capture: {detail}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            job_guard.close()

    def build_pass1_args(self) -> list[str]:
        """Construct controlled TSV extraction flags for Pass 1."""
        args = [
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ]
        for field_name in self.PASS1_FIELDS:
            args.extend(["-e", field_name])
        return args
