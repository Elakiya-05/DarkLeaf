"""Phase 3 Disk Forensics orchestrator."""

from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import DB_PATH, EXPECTED_DISK_SHA256, RESULTS_DIR
from src.disk_forensics.deleted_file_recovery import recover_deleted_files
from src.disk_forensics.filesystem_analyzer import parse_fat_filesystem
from src.disk_forensics.hash_verifier import verify_disk_integrity


def run_disk_forensics(
    image_path: Path,
    expected_sha256: str = EXPECTED_DISK_SHA256,
    output_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
    redact_flag: bool = False,
) -> Dict[str, Any]:
    """Run full Phase 3 disk forensics and write all required deliverables."""
    integrity = verify_disk_integrity(image_path, expected_sha256=expected_sha256)
    fs_analysis = parse_fat_filesystem(image_path)

    target_dir = output_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    recovery_dir = target_dir / "recovered_files"

    recovered = recover_deleted_files(image_path, fs_analysis, recovery_dir)

    visible_files = [
        e for e in fs_analysis["entries"] if not e["is_deleted"] and not e["is_volume_label"]
    ]
    deleted_files = [e for e in fs_analysis["entries"] if e["is_deleted"]]

    all_flags: List[str] = []
    all_staged: List[str] = []
    all_cross_matches: List[str] = []
    for rec in recovered:
        ind = rec["indicators"]
        for fl in ind["flags"]:
            val = "[REDACTED]" if redact_flag else fl
            if val not in all_flags:
                all_flags.append(val)
        for sf in ind["staged_files"]:
            if sf not in all_staged:
                all_staged.append(sf)
        for cm in ind["cross_phase_matches"]:
            if cm not in all_cross_matches:
                all_cross_matches.append(cm)

    summary: Dict[str, Any] = {
        "evidence_file": str(image_path),
        "integrity": integrity,
        "partition_info": fs_analysis["partition_info"],
        "filesystem": fs_analysis["filesystem"],
        "visible_files_count": len(visible_files),
        "deleted_files_count": len(deleted_files),
        "entries": fs_analysis["entries"],
        "recovered_files": recovered,
        "summary_indicators": {
            "disk_integrity_status": integrity["status"],
            "filesystem_type": fs_analysis["filesystem"]["type"],
            "visible_files": [e["filename"] for e in visible_files],
            "deleted_files": [e["filename"] for e in deleted_files],
            "staged_files": all_staged,
            "flags": all_flags,
            "flag_value": all_flags[0] if all_flags else "NOT FOUND",
            "cross_phase_matches": all_cross_matches,
        },
    }

    # 1. disk_analysis.json
    (target_dir / "disk_analysis.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    # 2. partition_analysis.txt
    pinfo = fs_analysis["partition_info"]
    fmeta = fs_analysis["filesystem"]
    part_lines = [
        "OPERATION DARKLEAF — PARTITION & FILESYSTEM ANALYSIS",
        "=" * 60,
        f"Image File        : {image_path}",
        f"Image Size        : {integrity['size_bytes']} bytes",
        f"SHA-256 Expected  : {integrity['expected_sha256']}",
        f"SHA-256 Actual    : {integrity['actual_sha256']}",
        f"Integrity Status  : {integrity['status']}",
        f"Layout Type       : {pinfo['layout_type']}",
        f"Boot Signature    : 0x{pinfo['boot_signature']}",
        f"OEM Name          : {fmeta['oem_name']}",
        f"Filesystem Type   : {fmeta['type']}",
        f"Bytes / Sector    : {fmeta['bytes_per_sector']}",
        f"Sectors / Cluster : {fmeta['sectors_per_cluster']} ({fmeta['cluster_size_bytes']} bytes)",
        f"FAT Offset        : {fmeta['fat_offset_bytes']} bytes",
        f"Root Dir Offset   : {fmeta['root_dir_offset_bytes']} bytes",
        f"Data Area Offset  : {fmeta['data_offset_bytes']} bytes",
    ]
    (target_dir / "partition_analysis.txt").write_text(
        "\n".join(part_lines) + "\n", encoding="utf-8"
    )

    # 3. filesystem_inventory.csv
    inv_csv = target_dir / "filesystem_inventory.csv"
    with inv_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "entry_index",
                "filename",
                "status",
                "attributes_hex",
                "start_cluster",
                "data_offset_bytes",
                "size_bytes",
                "created_at",
                "modified_at",
            ],
        )
        writer.writeheader()
        for e in fs_analysis["entries"]:
            writer.writerow(
                {
                    "entry_index": e["entry_index"],
                    "filename": e["filename"],
                    "status": e["status"],
                    "attributes_hex": e["attributes_hex"],
                    "start_cluster": e["start_cluster"],
                    "data_offset_bytes": e["data_offset_bytes"],
                    "size_bytes": e["size_bytes"],
                    "created_at": e["created_at"] or "",
                    "modified_at": e["modified_at"] or "",
                }
            )

    # 4. deleted_files.csv
    del_csv = target_dir / "deleted_files.csv"
    with del_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "original_entry",
                "recovered_filename",
                "recovery_status",
                "start_cluster",
                "data_offset_bytes",
                "size_bytes",
                "sha256",
            ],
        )
        writer.writeheader()
        for rec in recovered:
            writer.writerow(
                {
                    "original_entry": rec["original_entry"],
                    "recovered_filename": rec["recovered_filename"] or "",
                    "recovery_status": rec["recovery_status"],
                    "start_cluster": rec.get("start_cluster", ""),
                    "data_offset_bytes": rec.get("data_offset_bytes", ""),
                    "size_bytes": rec["size_bytes"],
                    "sha256": rec["sha256"] or "",
                }
            )

    # 5. disk_findings.txt
    find_lines = [
        "OPERATION DARKLEAF — PHASE 3 DISK FORENSICS FINDINGS",
        "=" * 60,
        f"Integrity Status  : {integrity['status']} ({integrity['actual_sha256']})",
        f"Filesystem        : {fmeta['type']} ({pinfo['layout_type']})",
        f"Visible Files     : {summary['summary_indicators']['visible_files']}",
        f"Deleted Files     : {summary['summary_indicators']['deleted_files']}",
        f"Staged Files      : {all_staged}",
        f"Extracted Flag    : {summary['summary_indicators']['flag_value']}",
        f"Cross-Phase Match : {all_cross_matches}",
    ]
    (target_dir / "disk_findings.txt").write_text(
        "\n".join(find_lines) + "\n", encoding="utf-8"
    )

    # 6. disk_evidence_references.csv
    refs_csv = target_dir / "disk_evidence_references.csv"
    with refs_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "artifact",
                "entry_index",
                "directory_offset_bytes",
                "data_offset_bytes",
                "size_bytes",
                "status",
                "notes",
            ],
        )
        writer.writeheader()
        for e in fs_analysis["entries"]:
            if e["is_volume_label"]:
                continue
            writer.writerow(
                {
                    "artifact": e["filename"],
                    "entry_index": e["entry_index"],
                    "directory_offset_bytes": e["directory_offset_bytes"],
                    "data_offset_bytes": e["data_offset_bytes"] or "",
                    "size_bytes": e["size_bytes"],
                    "status": e["status"],
                    "notes": "Recovered deleted staging list" if e["is_deleted"] else "Visible file",
                }
            )

    # 7. SQLite persistence
    target_db = db_path or DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS disk_summary (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                integrity_status TEXT,
                filesystem_type TEXT,
                visible_files_json TEXT,
                deleted_files_json TEXT,
                staged_files_json TEXT,
                cross_phase_matches_json TEXT
            )
            """
        )
        ind = summary["summary_indicators"]
        conn.execute(
            """
            INSERT OR REPLACE INTO disk_summary
            (id, integrity_status, filesystem_type, visible_files_json,
             deleted_files_json, staged_files_json, cross_phase_matches_json)
            VALUES (1, ?, ?, ?, ?, ?, ?)
            """,
            (
                ind["disk_integrity_status"],
                ind["filesystem_type"],
                json.dumps(ind["visible_files"]),
                json.dumps(ind["deleted_files"]),
                json.dumps(ind["staged_files"]),
                json.dumps(ind["cross_phase_matches"]),
            ),
        )
        conn.commit()

    return summary
