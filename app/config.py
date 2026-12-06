"""Central configuration, runtime path resolution, and operational limits."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import sys

SESSION_DIR_PREFIX = "WebShark_Session_"
DEFAULT_MAX_CAPTURE_BYTES = 250 * 1024 * 1024  # 250 MB configurable limit
DEFAULT_PROCESSING_TIMEOUT_SEC = 600  # 10 minutes configurable limit
DEFAULT_TSHARK_MAX_MEMORY_BYTES = 2500 * 1024 * 1024  # 2.5 GB Job Object cap


def get_runtime_base_dir() -> Path:
    """Resolve runtime root whether running from PyInstaller _MEIPASS or source."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


def resolve_tshark_executable(explicit_path: Path | None = None) -> Path:
    """Locate bundled TShark first; allow explicit/system fallback only in dev/CI."""
    if explicit_path is not None:
        resolved = explicit_path.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Explicit TShark binary not found: {resolved}")
        return resolved

    base_dir = get_runtime_base_dir()
    bundled_candidates = [
        base_dir / "tshark" / "tshark.exe",
        base_dir / "third_party" / "tshark_bundle" / "tshark.exe",
    ]
    for candidate in bundled_candidates:
        if candidate.is_file():
            return candidate.resolve()

    if getattr(sys, "frozen", False):
        raise FileNotFoundError(
            "Bundled tshark.exe is missing from the portable runtime package."
        )

    env_override = os.environ.get("WEBSHARK_DEV_TSHARK_PATH")
    if env_override and Path(env_override).is_file():
        return Path(env_override).resolve()

    which_tshark = shutil.which("tshark")
    if which_tshark:
        return Path(which_tshark).resolve()

    win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if win_default.is_file():
        return win_default

    raise FileNotFoundError("Unable to locate tshark executable for testing.")


@dataclass(slots=True)
class AnalysisConfig:
    """Configurable per-session operational limits."""

    max_capture_bytes: int = DEFAULT_MAX_CAPTURE_BYTES
    processing_timeout_sec: int = DEFAULT_PROCESSING_TIMEOUT_SEC
    tshark_max_memory_bytes: int = DEFAULT_TSHARK_MAX_MEMORY_BYTES
    temp_root_override: Path | None = None

    def validate(self) -> None:
        if self.max_capture_bytes <= 0:
            raise ValueError("max_capture_bytes must be positive.")
        if self.processing_timeout_sec <= 0:
            raise ValueError("processing_timeout_sec must be positive.")
        if self.tshark_max_memory_bytes < 128 * 1024 * 1024:
            raise ValueError("tshark_max_memory_bytes must be at least 128 MB.")
