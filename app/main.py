"""Standalone desktop entrypoint for WebShark Portable."""

from __future__ import annotations

import ctypes
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox

from app import __app_name__
from app.ui.main_window import MainWindow

SINGLE_INSTANCE_MUTEX_NAME = "Local\\WebSharkPortable_SingleInstance_v1"


def _acquire_single_instance_mutex() -> int | None:
    """Enforce one application instance per user session on Windows."""
    if sys.platform != "win32":
        return 1
    ERROR_ALREADY_EXISTS = 183
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel32.CreateMutexW(None, False, SINGLE_INSTANCE_MUTEX_NAME)
    if not handle:
        return 1
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return None
    return int(handle)


def main() -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)

    mutex_handle = _acquire_single_instance_mutex()
    if mutex_handle is None:
        QMessageBox.warning(
            None,
            __app_name__,
            "Another instance of WebShark Portable is already running.\n\n"
            "Version 1.0 supports one active analysis instance at a time.",
        )
        return 1

    try:
        window = MainWindow()
        window.show()
        return app.exec()
    finally:
        if sys.platform == "win32" and mutex_handle not in (None, 1):
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle(mutex_handle)


if __name__ == "__main__":
    raise SystemExit(main())
