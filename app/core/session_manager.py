"""Zero-retention ephemeral workspace lifecycle and orphan crash cleanup."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import uuid

from app.config import SESSION_DIR_PREFIX

LOCKFILE_NAME = "owner.json"


def _is_pid_running(pid: int) -> bool:
    """Check whether an OS process ID is still active without external packages."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5
        try:
            exit_code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True


def _best_effort_zero_and_unlink(file_path: Path) -> None:
    """Truncate/overwrite small metadata files best-effort before unlinking.

    Note: Standard OS deletion cannot guarantee physical flash erasure on SSDs.
    """
    try:
        if file_path.is_file() and not file_path.is_symlink():
            os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
            size = file_path.stat().st_size
            wipe_len = min(size, 16 * 1024 * 1024)
            with file_path.open("r+b") as fh:
                remaining = wipe_len
                chunk = b"\x00" * 65536
                while remaining > 0:
                    fh.write(chunk[: min(remaining, len(chunk))])
                    remaining -= len(chunk)
                fh.flush()
                fh.truncate(0)
    except OSError:
        pass
    finally:
        try:
            file_path.unlink(missing_ok=True)
        except OSError:
            pass


def _wipe_directory_tree(target_dir: Path) -> bool:
    """Recursively wipe files and delete an ephemeral session directory."""
    if not target_dir.exists():
        return True
    for root, _dirs, files in os.walk(target_dir, topdown=False):
        for fname in files:
            _best_effort_zero_and_unlink(Path(root) / fname)
    shutil.rmtree(target_dir, ignore_errors=True)
    return not target_dir.exists()


class SessionWorkspace:
    """Manages an isolated zero-retention directory for one active analysis session."""

    def __init__(self, temp_root: Path | None = None) -> None:
        self._temp_root = (temp_root or Path(tempfile.gettempdir())).resolve()
        self.session_id: str = uuid.uuid4().hex
        self.session_dir: Path = self._temp_root / f"{SESSION_DIR_PREFIX}{self.session_id}"
        self.ws_empty_config_dir: Path = self.session_dir / "ws_empty_config"
        self.sqlite_path: Path = self.session_dir / "session.db"
        self._closed = False

    def initialize(self) -> Path:
        """Create isolated session folder and write current PID ownership marker."""
        self.session_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        self.ws_empty_config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        lock_payload = {"pid": os.getpid(), "session_id": self.session_id}
        lock_file = self.session_dir / LOCKFILE_NAME
        lock_file.write_text(json.dumps(lock_payload), encoding="utf-8")
        self._closed = False
        return self.session_dir

    def destroy(self) -> bool:
        """Immediately destroy all temporary session files (Delete Analysis / Exit)."""
        self._closed = True
        return _wipe_directory_tree(self.session_dir)

    @property
    def is_active(self) -> bool:
        return not self._closed and self.session_dir.exists()

    @staticmethod
    def cleanup_abandoned_sessions(temp_root: Path | None = None) -> int:
        """Sweep stale WebShark_Session_* folders left behind by crashed runs."""
        root = (temp_root or Path(tempfile.gettempdir())).resolve()
        if not root.is_dir():
            return 0

        cleaned_count = 0
        current_pid = os.getpid()

        for entry in root.iterdir():
            if not entry.is_dir() or not entry.name.startswith(SESSION_DIR_PREFIX):
                continue

            owner_file = entry / LOCKFILE_NAME
            should_clean = False

            if not owner_file.is_file():
                should_clean = True
            else:
                try:
                    data = json.loads(owner_file.read_text(encoding="utf-8"))
                    owner_pid = int(data.get("pid", -1))
                    if owner_pid != current_pid and not _is_pid_running(owner_pid):
                        should_clean = True
                except (ValueError, OSError, TypeError):
                    should_clean = True

            if should_clean and _wipe_directory_tree(entry):
                cleaned_count += 1

        return cleaned_count
