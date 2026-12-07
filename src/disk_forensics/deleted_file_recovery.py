"""Deleted file recovery and forensic indicator extraction for FAT images."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

FLAG_REGEX = re.compile(r"FLAG\{[^}\r\n]+\}")
STAGED_FILES_REGEX = re.compile(r"Files\s+staged:\s*(.+)", re.IGNORECASE)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_indicators_from_text(text: str) -> Dict[str, Any]:
    """Extract FLAG{...}, staged filenames, and cross-phase indicators from text."""
    flags = FLAG_REGEX.findall(text)
    staged_files: List[str] = []
    if m := STAGED_FILES_REGEX.search(text):
        staged_files = [item.strip() for item in m.group(1).split(",") if item.strip()]

    ips = []
    for ip in IP_REGEX.findall(text):
        if ip not in ips:
            ips.append(ip)

    keywords = ["backup_svc", "45.77.201.9", "gate.php", "darkleaf-c2.net"]
    matched_keywords = [kw for kw in keywords if kw.lower() in text.lower()]

    return {
        "flags": flags,
        "flag_found": bool(flags),
        "staged_files": staged_files,
        "ips_mentioned": ips,
        "cross_phase_matches": matched_keywords,
    }


def recover_deleted_files(
    image_path: Path,
    fs_analysis: Dict[str, Any],
    recovery_dir: Path,
) -> List[Dict[str, Any]]:
    """Recover deleted file contents from unallocated/contiguous clusters into recovery_dir."""
    img = Path(image_path).read_bytes()
    fs_meta = fs_analysis["filesystem"]
    data_start = fs_meta["data_offset_bytes"]
    cluster_size = fs_meta["cluster_size_bytes"]

    recovery_dir.mkdir(parents=True, exist_ok=True)
    recovered_records: List[Dict[str, Any]] = []

    for entry in fs_analysis["entries"]:
        if not entry["is_deleted"] or entry["is_directory"] or entry["is_volume_label"]:
            continue

        start_clus = entry["start_cluster"]
        file_size = entry["size_bytes"]
        if start_clus < 2 or file_size <= 0:
            recovered_records.append(
                {
                    "original_entry": entry["filename"],
                    "recovered_filename": None,
                    "recovered_path": None,
                    "size_bytes": file_size,
                    "sha256": None,
                    "recovery_status": "UNRECOVERABLE (missing cluster/size)",
                    "indicators": extract_indicators_from_text(""),
                }
            )
            continue

        offset = data_start + (start_clus - 2) * cluster_size
        raw_bytes = img[offset : offset + file_size]
        if len(raw_bytes) < file_size:
            status = "PARTIAL"
        else:
            status = "RECOVERED"

        safe_name = entry["filename"].replace("?", "_deleted_")
        out_path = recovery_dir / safe_name
        out_path.write_bytes(raw_bytes)
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        text_preview = raw_bytes.decode("utf-8", errors="replace")

        recovered_records.append(
            {
                "original_entry": entry["filename"],
                "recovered_filename": safe_name,
                "recovered_path": str(out_path),
                "start_cluster": start_clus,
                "data_offset_bytes": offset,
                "size_bytes": len(raw_bytes),
                "sha256": sha256,
                "recovery_status": status,
                "content_text": text_preview,
                "indicators": extract_indicators_from_text(text_preview),
            }
        )

    return recovered_records
