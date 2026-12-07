"""Validation helpers for Operation DarkLeaf."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Tuple

SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


def is_valid_sha256(value: str) -> bool:
    """Return True if value is a 64-character hexadecimal SHA-256 string."""
    return bool(isinstance(value, str) and SHA256_PATTERN.match(value.strip()))


def validate_file_readable(path: Path) -> Tuple[bool, str]:
    """Check whether a file exists and can be opened for reading."""
    target = Path(path)
    if not target.exists():
        return False, f"File does not exist: {target}"
    if not target.is_file():
        return False, f"Path is not a file: {target}"
    try:
        with target.open("rb") as handle:
            handle.read(1)
        return True, "OK"
    except OSError as exc:
        return False, f"Cannot read file {target}: {exc}"
