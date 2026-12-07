"""Phase 5 automated tests: Streamlit dashboard, data loader, redaction, and PDF export."""

import json
from pathlib import Path

import pandas as pd
from streamlit.testing.v1 import AppTest

from config.settings import RESULTS_DIR
from dashboard.data_loader import (
    build_risk_register,
    load_csv_safe,
    load_investigation_bundle,
    load_json_safe,
)
from src.reporting.pdf_generator import generate_dashboard_summary_pdf


def test_5_1_dashboard_application_startup() -> None:
    """TEST 5.1: Streamlit application starts successfully."""
    at = AppTest.from_file("app.py", default_timeout=20)
    at.run()
    assert not at.exception
    assert len(at.header) >= 1
    assert "Executive Overview" in at.header[0].value


def test_5_2_evidence_data_loading() -> None:
    """TEST 5.2: Evidence data loads cleanly from Phase 1-4 outputs."""
    bundle = load_investigation_bundle(RESULTS_DIR, redact=True)
    for key in ("manifest", "network", "ssh", "disk", "correlation"):
        assert bundle["json"][key]["status"] == "OK"
    for csv_name in bundle["csv"]:
        assert bundle["csv"][csv_name]["status"] == "OK"


def test_5_3_missing_evidence_file_handling(tmp_path: Path) -> None:
    """TEST 5.3: Missing evidence files return MISSING status without crashing."""
    res_json = load_json_safe(tmp_path / "nonexistent.json")
    assert res_json["status"] == "MISSING"
    assert res_json["data"] is None

    res_csv = load_csv_safe(tmp_path / "nonexistent.csv", required_columns=["a"])
    assert res_csv["status"] == "MISSING"
    assert res_csv["data"].empty


def test_5_4_malformed_json_handling(tmp_path: Path) -> None:
    """TEST 5.4: Malformed JSON files are handled safely."""
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    res = load_json_safe(bad)
    assert res["status"] == "MALFORMED"
    assert res["data"] is None


def test_5_5_csv_schema_validation(tmp_path: Path) -> None:
    """TEST 5.5: CSV files missing required columns are rejected as MALFORMED."""
    bad_csv = tmp_path / "bad.csv"
    pd.DataFrame({"wrong_col": [1, 2]}).to_csv(bad_csv, index=False)
    res = load_csv_safe(bad_csv, required_columns=["sequence", "timestamp"])
    assert res["status"] == "MALFORMED"
    assert "Missing required columns" in res["error"]


def _run_page(page_name: str) -> AppTest:
    at = AppTest.from_file("app.py", default_timeout=20)
    at.run()
    at.sidebar.radio[0].set_value(page_name).run()
    assert not at.exception
    return at


def test_5_6_network_findings_display() -> None:
    """TEST 5.6: Network Forensics page renders verified findings."""
    at = _run_page("Network Forensics")
    assert "Network Forensics" in at.header[0].value
    assert any(m.value == "10.10.0.50" for m in at.metric)


def test_5_7_ssh_findings_display() -> None:
    """TEST 5.7: SSH Log Analysis page renders verified findings."""
    at = _run_page("SSH Log Analysis")
    assert "SSH Log Analysis" in at.header[0].value
    assert any(m.value == "backup_svc" for m in at.metric)


def test_5_8_disk_findings_display() -> None:
    """TEST 5.8: Disk Forensics page renders verified findings."""
    at = _run_page("Disk Forensics")
    assert "Disk Forensics" in at.header[0].value
    assert any(m.value == "FAT12" for m in at.metric)


def test_5_9_correlation_data_display() -> None:
    """TEST 5.9: Evidence Correlation page renders without error."""
    at = _run_page("Evidence Correlation")
    assert "Cross-Phase Evidence Correlation" in at.header[0].value


def test_5_10_timeline_and_remaining_pages_display() -> None:
    """TEST 5.10: Attack Timeline and remaining pages (MITRE, Risk, Detection, IR) render cleanly."""
    for page in [
        "Attack Timeline",
        "MITRE ATT&CK Mapping",
        "Risk Assessment",
        "Detection Rules",
        "Incident Response",
    ]:
        _run_page(page)


def test_5_11_sensitive_data_redaction() -> None:
    """TEST 5.11: Plaintext FTP password and FLAG{...} are redacted in public bundle."""
    bundle = load_investigation_bundle(RESULTS_DIR, redact=True)
    serialized = json.dumps(bundle["json"])
    assert "Spr1ng#Backup2026" not in serialized
    assert "br1ghtleaf_pwn3d_by_darkleaf" not in serialized

    for csv_entry in bundle["csv"].values():
        if csv_entry["status"] == "OK" and not csv_entry["data"].empty:
            csv_text = csv_entry["data"].to_string()
            assert "Spr1ng#Backup2026" not in csv_text
            assert "br1ghtleaf_pwn3d_by_darkleaf" not in csv_text


def test_5_12_pdf_report_generation(tmp_path: Path) -> None:
    """TEST 5.12: PDF report generation produces valid PDF bytes and works from UI."""
    bundle = load_investigation_bundle(RESULTS_DIR, redact=True)
    risk_df = build_risk_register(bundle)
    out_pdf = tmp_path / "summary.pdf"
    pdf_bytes = generate_dashboard_summary_pdf(bundle, risk_df, output_path=out_pdf)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000
    assert out_pdf.exists()

    at = _run_page("Report Generation")
    at.button[0].click().run()
    assert not at.exception
    assert len(at.success) >= 1
