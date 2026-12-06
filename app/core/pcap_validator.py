"""Strict offline input validation for PCAP and PCAPNG capture files."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path


class CaptureFormat(str, Enum):
    PCAP_USEC_LE = "PCAP (microsecond, little-endian)"
    PCAP_USEC_BE = "PCAP (microsecond, big-endian)"
    PCAP_NSEC_LE = "PCAP (nanosecond, little-endian)"
    PCAP_NSEC_BE = "PCAP (nanosecond, big-endian)"
    PCAPNG = "PCAPNG"


MAGIC_TO_FORMAT: dict[bytes, CaptureFormat] = {
    b"\xd4\xc3\xb2\xa1": CaptureFormat.PCAP_USEC_LE,
    b"\xa1\xb2\xc3\xd4": CaptureFormat.PCAP_USEC_BE,
    b"\x4d\x3c\xb2\xa1": CaptureFormat.PCAP_NSEC_LE,
    b"\xa1\xb2\x3c\x4d": CaptureFormat.PCAP_NSEC_BE,
}

PCAPNG_SHB_TYPE = b"\x0a\x0d\x0d\x0a"
PCAPNG_BYTE_ORDER_LE = b"\x4d\x3c\x2b\x1a"
PCAPNG_BYTE_ORDER_BE = b"\x1a\x2b\x3c\x4d"

MIN_PCAP_HEADER_BYTES = 24
MIN_PCAPNG_SHB_BYTES = 28


class CaptureValidationError(ValueError):
    """Raised when a candidate capture file fails path, size, or header checks."""


@dataclass(frozen=True, slots=True)
class ValidatedCapture:
    path: Path
    file_size_bytes: int
    capture_format: CaptureFormat


def validate_capture_file(
    raw_path: str | os.PathLike[str],
    max_size_bytes: int,
) -> ValidatedCapture:
    """Validate path safety, read permissions, size bounds, and magic headers.

    Never modifies the file or updates file contents.
    """
    if not raw_path or "\x00" in str(raw_path):
        raise CaptureValidationError("Invalid capture file path.")

    candidate = Path(raw_path)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise CaptureValidationError(f"Capture file does not exist or is inaccessible: {exc}") from exc

    if not resolved.is_file():
        raise CaptureValidationError("Selected path is not a regular file.")

    try:
        stat_info = resolved.stat()
    except OSError as exc:
        raise CaptureValidationError(f"Cannot read capture file attributes: {exc}") from exc

    size_bytes = stat_info.st_size
    if size_bytes == 0:
        raise CaptureValidationError("Capture file is empty (0 bytes).")

    if size_bytes > max_size_bytes:
        limit_mb = max_size_bytes / (1024 * 1024)
        actual_mb = size_bytes / (1024 * 1024)
        raise CaptureValidationError(
            f"Capture size ({actual_mb:.2f} MB) exceeds configured limit ({limit_mb:.2f} MB)."
        )

    try:
        with resolved.open("rb") as fh:
            header = fh.read(MIN_PCAPNG_SHB_BYTES)
    except OSError as exc:
        raise CaptureValidationError(f"Unable to open capture file for reading: {exc}") from exc

    if len(header) < 4:
        raise CaptureValidationError("File is too small to contain a valid PCAP/PCAPNG header.")

    magic = header[:4]
    if magic in MAGIC_TO_FORMAT:
        if len(header) < MIN_PCAP_HEADER_BYTES:
            raise CaptureValidationError("Truncated classic PCAP global header (< 24 bytes).")
        return ValidatedCapture(
            path=resolved,
            file_size_bytes=size_bytes,
            capture_format=MAGIC_TO_FORMAT[magic],
        )

    if magic == PCAPNG_SHB_TYPE:
        if len(header) < MIN_PCAPNG_SHB_BYTES:
            raise CaptureValidationError("Truncated PCAPNG Section Header Block (< 28 bytes).")
        byte_order_magic = header[8:12]
        if byte_order_magic not in (PCAPNG_BYTE_ORDER_LE, PCAPNG_BYTE_ORDER_BE):
            raise CaptureValidationError("Corrupt PCAPNG Section Header byte-order magic.")
        return ValidatedCapture(
            path=resolved,
            file_size_bytes=size_bytes,
            capture_format=CaptureFormat.PCAPNG,
        )

    raise CaptureValidationError(
        "Unsupported or corrupt capture format. Expected classic PCAP or PCAPNG."
    )
