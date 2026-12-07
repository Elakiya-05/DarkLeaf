"""Phase 7 automated tests: 10-20 page Forensic PDF report generation & validation."""

from pathlib import Path

from pypdf import PdfReader

from config.settings import REPORTS_DIR
from src.reporting.full_report_generator import generate_full_forensic_report


def _extract_pdf_text(pdf_path: Path) -> tuple[int, str]:
    reader = PdfReader(str(pdf_path))
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    return len(reader.pages), text


def test_7_1_pdf_generation(tmp_path: Path) -> None:
    """TEST 7.1: Official forensic PDF generates successfully."""
    out_pdf = tmp_path / "test_report.pdf"
    val = generate_full_forensic_report(output_path=out_pdf)
    assert val["exists"] is True
    assert out_pdf.exists()
    assert out_pdf.read_bytes().startswith(b"%PDF-")


def test_7_2_page_count_between_10_and_20() -> None:
    """TEST 7.2: Generated PDF page count is between 10 and 20."""
    pdf_path = REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf"
    assert pdf_path.exists()
    pages, _ = _extract_pdf_text(pdf_path)
    assert 10 <= pages <= 20


def test_7_3_executive_summary_presence() -> None:
    """TEST 7.3: Executive Summary section is present and complete."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "Executive Summary" in text
    assert "BrightLeaf Organics" in text
    assert "exfiltration remains unverified" in text.lower()


def test_7_4_evidence_inventory_presence() -> None:
    """TEST 7.4: Evidence inventory and SHA-256 verification are present."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "Evidence Inventory" in text
    normalized = "".join(text.split())
    assert "048d855597d5345e58498caa71e8959862c694f38b7392ead7aac342998162de" in normalized


def test_7_5_network_findings_presence() -> None:
    """TEST 7.5: Network forensics findings and C2 domain are present."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "10.10.0.50" in text
    assert "10.10.0.20" in text
    assert "45.77.201.9" in text
    assert "update.darkleaf-c2.net" in text


def test_7_6_ssh_findings_presence() -> None:
    """TEST 7.6: SSH password spray, compromise, sudo, and cron findings are present."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "backup_svc" in text
    assert "password spraying" in text.lower()
    assert "crontab" in text.lower()


def test_7_7_disk_findings_presence() -> None:
    """TEST 7.7: Disk forensics, FAT12, ?TAGING.TXT, and staged files are present."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "FAT12" in text
    assert "?TAGING.TXT" in text
    assert "customers.csv" in text
    assert "payroll_2026.xlsx" in text
    assert "vpn_keys.zip" in text


def test_7_8_correlation_and_timeline_presence() -> None:
    """TEST 7.8: Cross-phase correlation, timeline, MITRE, and risk register are present."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "Cross-Phase Evidence Correlation" in text
    assert "MITRE ATT&CK" in text
    assert "T1110" in text
    assert "Risk Assessment" in text


def test_7_9_sensitive_data_redaction() -> None:
    """TEST 7.9: Plaintext FTP password and challenge flag are absent from PDF text."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "Spr1ng#Backup2026" not in text
    assert "br1ghtleaf_pwn3d_by_darkleaf" not in text
    assert "FLAG{" not in text


def test_7_10_evidence_reference_and_validation_file() -> None:
    """TEST 7.10: Evidence references and pdf_validation.txt are present and accurate."""
    _, text = _extract_pdf_text(REPORTS_DIR / "Operation_DarkLeaf_Forensic_Report.pdf")
    assert "Packets #1" in text
    assert "Line #17" in text
    assert "Cluster #4" in text

    val_file = REPORTS_DIR / "pdf_validation.txt"
    assert val_file.exists()
    val_text = val_file.read_text(encoding="utf-8")
    assert "Password Redacted        : True" in val_text
    assert "Flag Redacted            : True" in val_text
