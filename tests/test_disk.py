"""Phase 3 automated tests: Disk forensics with synthetic FAT12 fixtures and actual evidence verification."""

import hashlib
import struct
from pathlib import Path

import pytest

from config.settings import EVIDENCE_FILES, EXPECTED_DISK_SHA256
from src.disk_forensics.deleted_file_recovery import (
    extract_indicators_from_text,
    recover_deleted_files,
)
from src.disk_forensics.disk_analyzer import run_disk_forensics
from src.disk_forensics.filesystem_analyzer import (
    analyze_partition_table,
    parse_fat_filesystem,
)
from src.disk_forensics.hash_verifier import DiskImageError, verify_disk_integrity


def _build_synthetic_fat12_image(path: Path, include_flag: bool = True) -> Path:
    """Create a minimal valid 64KB FAT12 superfloppy image with one visible and one deleted file."""
    bps = 512
    spc = 1
    res_sec = 1
    num_fats = 2
    root_ents = 16
    fat_sz = 1
    tot_sec = 128

    img = bytearray(tot_sec * bps)

    # Boot sector / BPB
    img[0:3] = b"\xeb\x3c\x90"
    img[3:11] = b"MSWIN4.1"
    struct.pack_into("<HBHBHHBH", img, 11, bps, spc, res_sec, num_fats, root_ents, tot_sec, 0xF0, fat_sz)
    img[54:62] = b"FAT12   "
    img[510:512] = b"\x55\xaa"

    fat_start = res_sec * bps
    root_start = (res_sec + num_fats * fat_sz) * bps
    data_start = root_start + ((root_ents * 32 + bps - 1) // bps) * bps

    # Visible file: INFO.TXT at cluster 2
    visible_payload = b"Visible test file\n"
    ent0 = bytearray(32)
    ent0[0:8] = b"INFO    "
    ent0[8:11] = b"TXT"
    ent0[11] = 0x20
    struct.pack_into("<HI", ent0, 26, 2, len(visible_payload))
    img[root_start : root_start + 32] = ent0
    img[data_start : data_start + len(visible_payload)] = visible_payload

    # Deleted file: ?ECRET.TXT at cluster 3
    if include_flag:
        del_payload = (
            b"Compromised account: backup_svc\n"
            b"Exfil target: 45.77.201.9\n"
            b"Persistence: gate.php\n"
            b"Files staged: test_a.csv, test_b.zip\n"
            b"FLAG{synthetic_test_flag}\n"
        )
    else:
        del_payload = b"Deleted note without any flag.\n"

    ent1 = bytearray(32)
    ent1[0] = 0xE5
    ent1[1:8] = b"ECRET  "
    ent1[8:11] = b"TXT"
    ent1[11] = 0x20
    struct.pack_into("<HI", ent1, 26, 3, len(del_payload))
    img[root_start + 32 : root_start + 64] = ent1
    clus3_off = data_start + (3 - 2) * spc * bps
    img[clus3_off : clus3_off + len(del_payload)] = del_payload

    path.write_bytes(bytes(img))
    return path


def test_3_1_disk_image_hash_calculation(tmp_path: Path) -> None:
    """TEST 3.1: Disk image hash calculation."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    expected = hashlib.sha256(img_file.read_bytes()).hexdigest()
    res = verify_disk_integrity(img_file, expected_sha256=expected)
    assert res["actual_sha256"] == expected
    assert res["size_bytes"] == 65536


def test_3_2_expected_hash_verification_pass(tmp_path: Path) -> None:
    """TEST 3.2: Matching hash returns PASS."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    expected = hashlib.sha256(img_file.read_bytes()).hexdigest()
    res = verify_disk_integrity(img_file, expected_sha256=expected)
    assert res["status"] == "PASS"
    assert res["integrity_match"] is True


def test_3_3_hash_mismatch_detection_fail(tmp_path: Path) -> None:
    """TEST 3.3: Mismatched hash returns FAIL."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    res = verify_disk_integrity(img_file, expected_sha256="0" * 64)
    assert res["status"] == "FAIL"
    assert res["integrity_match"] is False


def test_3_4_partition_table_parsing(tmp_path: Path) -> None:
    """TEST 3.4: Partition table parsing (superfloppy VBR and MBR)."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    pinfo = analyze_partition_table(img_file.read_bytes())
    assert pinfo["partition_count"] == 1
    assert "Superfloppy" in pinfo["layout_type"]

    # Synthetic MBR with 1 partition entry
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x80, b"\x00\x00\x00", 0x01, b"\x00\x00\x00", 2048, 4096)
    mbr[510:512] = b"\x55\xaa"
    mbr_info = analyze_partition_table(bytes(mbr))
    assert mbr_info["layout_type"] == "MBR Partitioned"
    assert mbr_info["partitions"][0]["start_lba"] == 2048
    assert mbr_info["partitions"][0]["sectors"] == 4096


def test_3_5_filesystem_identification(tmp_path: Path) -> None:
    """TEST 3.5: Filesystem identification."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    fs = parse_fat_filesystem(img_file)
    assert fs["filesystem"]["type"] == "FAT12"
    assert fs["filesystem"]["bytes_per_sector"] == 512


def test_3_6_file_inventory_generation(tmp_path: Path) -> None:
    """TEST 3.6: File inventory generation."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    fs = parse_fat_filesystem(img_file)
    names = [e["filename"] for e in fs["entries"]]
    assert "INFO.TXT" in names
    assert "?ECRET.TXT" in names


def test_3_7_deleted_file_identification(tmp_path: Path) -> None:
    """TEST 3.7: Deleted file identification."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img")
    fs = parse_fat_filesystem(img_file)
    deleted = [e for e in fs["entries"] if e["is_deleted"]]
    assert len(deleted) == 1
    assert deleted[0]["filename"] == "?ECRET.TXT"
    assert deleted[0]["start_cluster"] == 3


def test_3_8_file_recovery_and_flag_extraction(tmp_path: Path) -> None:
    """TEST 3.8: File recovery success, hash verification, and missing flag handling."""
    img_file = _build_synthetic_fat12_image(tmp_path / "disk.img", include_flag=True)
    fs = parse_fat_filesystem(img_file)
    rec_dir = tmp_path / "recovered"
    recovered = recover_deleted_files(img_file, fs, rec_dir)
    assert len(recovered) == 1
    assert recovered[0]["recovery_status"] == "RECOVERED"
    assert Path(recovered[0]["recovered_path"]).exists()
    assert recovered[0]["indicators"]["flags"] == ["FLAG{synthetic_test_flag}"]

    # Missing flag must report not found, never fabricated
    no_flag_img = _build_synthetic_fat12_image(tmp_path / "noflag.img", include_flag=False)
    res = run_disk_forensics(
        no_flag_img,
        expected_sha256=hashlib.sha256(no_flag_img.read_bytes()).hexdigest(),
        output_dir=tmp_path / "out_noflag",
        db_path=tmp_path / "noflag.db",
    )
    assert res["summary_indicators"]["flag_value"] == "NOT FOUND"


def test_3_9_missing_or_corrupted_image_handling(tmp_path: Path) -> None:
    """TEST 3.9: Missing or corrupted image handling."""
    with pytest.raises(DiskImageError):
        verify_disk_integrity(tmp_path / "missing.img")

    corrupt = tmp_path / "corrupt.img"
    corrupt.write_bytes(b"SHORT_CORRUPT_DATA")
    with pytest.raises(DiskImageError):
        parse_fat_filesystem(corrupt)


def test_3_10_cross_phase_indicator_matching() -> None:
    """TEST 3.10: Cross-phase indicator matching."""
    sample = "account: backup_svc | c2: 45.77.201.9 | uri: gate.php | domain: darkleaf-c2.net"
    ind = extract_indicators_from_text(sample)
    assert set(ind["cross_phase_matches"]) == {
        "backup_svc",
        "45.77.201.9",
        "gate.php",
        "darkleaf-c2.net",
    }


def test_3_11_actual_challenge_disk_image_integration(tmp_path: Path) -> None:
    """Integration test: Verify actual Operation DarkLeaf evidence_disk.img findings."""
    before_hash = verify_disk_integrity(EVIDENCE_FILES["disk_img"])["actual_sha256"]
    assert before_hash == EXPECTED_DISK_SHA256

    res = run_disk_forensics(
        EVIDENCE_FILES["disk_img"],
        expected_sha256=EXPECTED_DISK_SHA256,
        output_dir=tmp_path / "actual_out",
        db_path=tmp_path / "actual.db",
    )
    ind = res["summary_indicators"]
    assert ind["disk_integrity_status"] == "PASS"
    assert ind["filesystem_type"] == "FAT12"
    assert "README.TXT" in ind["visible_files"]
    assert "NOTES.TXT" in ind["visible_files"]
    assert "?TAGING.TXT" in ind["deleted_files"]
    assert ind["staged_files"] == ["customers.csv", "payroll_2026.xlsx", "vpn_keys.zip"]
    assert ind["flag_value"] == "FLAG{br1ghtleaf_pwn3d_by_darkleaf}"
    assert set(["backup_svc", "45.77.201.9", "gate.php"]).issubset(
        set(ind["cross_phase_matches"])
    )

    # Confirm original disk image remains unmodified
    after_hash = verify_disk_integrity(EVIDENCE_FILES["disk_img"])["actual_sha256"]
    assert after_hash == before_hash
