"""Phase 0 automated tests: Project initialization, evidence integrity, and imports."""

import hashlib
import importlib
from pathlib import Path

import pytest

from config.settings import EVIDENCE_FILES, EXPECTED_DISK_SHA256
from src.utils.evidence_manager import (
    EvidenceNotFoundError,
    calculate_sha256,
    open_readonly_binary,
    verify_evidence_files,
)
from src.utils.validators import is_valid_sha256, validate_file_readable


def test_0_1_all_evidence_files_exist() -> None:
    """TEST 0.1: Verify all evidence files exist."""
    for key, path in EVIDENCE_FILES.items():
        assert Path(path).exists(), f"Missing evidence file '{key}': {path}"
        assert Path(path).is_file(), f"Evidence path '{key}' is not a file: {path}"


def test_0_2_evidence_files_open_readonly() -> None:
    """TEST 0.2: Verify that files can be opened in read-only analysis mode."""
    for key, path in EVIDENCE_FILES.items():
        ok, msg = validate_file_readable(Path(path))
        assert ok, f"Failed readability check for '{key}': {msg}"
        with open_readonly_binary(Path(path)) as handle:
            assert handle.mode == "rb"
            header = handle.read(4)
            assert len(header) > 0, f"Evidence file '{key}' appears empty"


def test_0_3_sha256_calculations_work(tmp_path: Path) -> None:
    """TEST 0.3: Verify SHA-256 calculations work on known data and disk image."""
    sample = tmp_path / "sample.bin"
    payload = b"Operation DarkLeaf Forensic Integrity Check"
    sample.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    actual = calculate_sha256(sample)
    assert actual == expected
    assert is_valid_sha256(actual)

    manifest = verify_evidence_files()
    assert manifest["disk_img"]["sha256"] == EXPECTED_DISK_SHA256
    assert manifest["disk_img"]["integrity_match"] is True


def test_0_4_missing_evidence_raises_clear_error(tmp_path: Path) -> None:
    """TEST 0.4: Verify missing evidence files generate understandable errors."""
    missing = tmp_path / "nonexistent_evidence.pcap"
    with pytest.raises(EvidenceNotFoundError, match="nonexistent_evidence.pcap"):
        calculate_sha256(missing)

    with pytest.raises(EvidenceNotFoundError, match="Missing required evidence 'pcap'"):
        verify_evidence_files({"pcap": missing})


def test_0_5_project_imports_without_errors() -> None:
    """TEST 0.5: Verify the project imports without Python errors."""
    modules = [
        "app",
        "config.settings",
        "src",
        "src.network_forensics",
        "src.log_forensics",
        "src.disk_forensics",
        "src.correlation",
        "src.reporting",
        "src.utils.evidence_manager",
        "src.utils.validators",
        "dashboard",
    ]
    for mod_name in modules:
        mod = importlib.import_module(mod_name)
        assert mod is not None
