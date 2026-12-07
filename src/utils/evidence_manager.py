"""Read-only evidence management, hashing, and manifest generation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from config.settings import DB_PATH, EVIDENCE_FILES, EXPECTED_DISK_SHA256, RESULTS_DIR


class EvidenceNotFoundError(FileNotFoundError):
    """Raised when a required forensic evidence file is missing."""


def calculate_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Calculate the SHA-256 hex digest of a file opened in read-only binary mode."""
    path = Path(file_path)
    if not path.exists():
        raise EvidenceNotFoundError(f"Evidence file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Evidence path is not a regular file: {path}")

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def open_readonly_binary(file_path: Path):
    """Open an evidence file strictly in read-only binary mode."""
    path = Path(file_path)
    if not path.exists():
        raise EvidenceNotFoundError(f"Evidence file not found: {path}")
    return path.open("rb")


def verify_evidence_files(
    evidence_map: Optional[Dict[str, Path]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Verify existence, readability, size, and SHA-256 of all configured evidence files."""
    targets = evidence_map if evidence_map is not None else EVIDENCE_FILES
    manifest: Dict[str, Dict[str, Any]] = {}

    for key, path in targets.items():
        file_path = Path(path)
        if not file_path.exists():
            raise EvidenceNotFoundError(
                f"Missing required evidence '{key}' at expected path: {file_path}"
            )
        sha256_hash = calculate_sha256(file_path)
        stat = file_path.stat()
        entry: Dict[str, Any] = {
            "evidence_id": key,
            "filename": file_path.name,
            "path": str(file_path),
            "size_bytes": stat.st_size,
            "sha256": sha256_hash,
            "readable": True,
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        if key == "disk_img":
            entry["expected_sha256"] = EXPECTED_DISK_SHA256
            entry["integrity_match"] = sha256_hash.lower() == EXPECTED_DISK_SHA256.lower()
        manifest[key] = entry

    return manifest


def save_evidence_manifest(
    manifest: Dict[str, Dict[str, Any]],
    output_path: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> Path:
    """Persist the evidence manifest to JSON and SQLite metadata store."""
    target_json = output_path or (RESULTS_DIR / "evidence_manifest.json")
    target_json.parent.mkdir(parents=True, exist_ok=True)
    with target_json.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)

    target_db = db_path or DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_manifest (
                evidence_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                integrity_match INTEGER,
                verified_at_utc TEXT NOT NULL
            )
            """
        )
        for key, item in manifest.items():
            integrity = (
                int(item["integrity_match"]) if "integrity_match" in item else None
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO evidence_manifest
                (evidence_id, filename, size_bytes, sha256, integrity_match, verified_at_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    item["filename"],
                    item["size_bytes"],
                    item["sha256"],
                    integrity,
                    item["verified_at_utc"],
                ),
            )
        conn.commit()

    return target_json
