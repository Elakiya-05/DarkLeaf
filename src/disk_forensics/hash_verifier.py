"""Disk image SHA-256 integrity verification (read-only)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from config.settings import EXPECTED_DISK_SHA256
from src.utils.evidence_manager import EvidenceNotFoundError, calculate_sha256


class DiskImageError(Exception):
    """Raised when a disk image is missing, unreadable, or malformed."""


def verify_disk_integrity(
    image_path: Path,
    expected_sha256: str = EXPECTED_DISK_SHA256,
) -> Dict[str, Any]:
    """Verify disk image SHA-256 without modifying the original evidence."""
    path = Path(image_path)
    try:
        actual_sha256 = calculate_sha256(path)
    except (EvidenceNotFoundError, ValueError, OSError) as exc:
        raise DiskImageError(f"Unable to verify disk image '{path}': {exc}") from exc

    size_bytes = path.stat().st_size
    matched = actual_sha256.lower() == expected_sha256.strip().lower()
    return {
        "image_path": str(path),
        "filename": path.name,
        "size_bytes": size_bytes,
        "expected_sha256": expected_sha256.lower(),
        "actual_sha256": actual_sha256.lower(),
        "status": "PASS" if matched else "FAIL",
        "integrity_match": matched,
        "tool_used": "Python hashlib.sha256 (read-only binary stream)",
    }
