"""Phase 8 automated tests: GitHub readiness, sanitization, and deployment verification."""

from pathlib import Path

from config.settings import BASE_DIR, EVIDENCE_FILES, EXPECTED_DISK_SHA256, RESULTS_DIR
from dashboard.data_loader import build_risk_register, load_investigation_bundle
from src.reporting.pdf_generator import generate_dashboard_summary_pdf
from src.utils.evidence_manager import calculate_sha256


def test_8_1_required_repo_files_exist() -> None:
    """TEST 8.1: Core repository and deployment files exist."""
    for rel in [
        "app.py",
        "requirements.txt",
        "README.md",
        ".gitignore",
        "PROJECT_PROGRESS.md",
        "detection/darkleaf_password_spray.yml",
    ]:
        assert (BASE_DIR / rel).exists(), f"Missing repo file: {rel}"


def test_8_2_gitignore_excludes_private_evidence() -> None:
    """TEST 8.2: .gitignore excludes raw evidence, recovered files, and unredacted reports."""
    gi = (BASE_DIR / ".gitignore").read_text(encoding="utf-8")
    for pattern in [
        "data/private_evidence/",
        "*.pcap",
        "*.img",
        "*.log",
        "results/recovered_files/",
        "reports/*.pdf",
    ]:
        assert pattern in gi


def test_8_3_real_results_redacted_when_loaded() -> None:
    """TEST 8.3: Real results loaded with redact=True contain no plaintext password or flag."""
    bundle = load_investigation_bundle(results_dir=RESULTS_DIR, redact=True)
    for key, entry in bundle["json"].items():
        assert entry["status"] == "OK", f"JSON {key} failed to load"
        serialized = str(entry["data"])
        assert "Spr1ng#Backup2026" not in serialized
        assert "br1ghtleaf_pwn3d_by_darkleaf" not in serialized


def test_8_4_requirements_parseable() -> None:
    """TEST 8.4: requirements.txt lists core dependencies cleanly."""
    reqs = (BASE_DIR / "requirements.txt").read_text(encoding="utf-8")
    for pkg in ["streamlit", "plotly", "pandas", "scapy", "reportlab", "pypdf", "pytest"]:
        assert pkg.lower() in reqs.lower()


def test_8_5_dashboard_loads_real_results() -> None:
    """TEST 8.5: Dashboard bundle loads cleanly from real results directory."""
    bundle = load_investigation_bundle(results_dir=RESULTS_DIR, redact=True)
    assert bundle["json"]["network"]["status"] == "OK"
    assert bundle["json"]["ssh"]["status"] == "OK"
    assert bundle["json"]["disk"]["status"] == "OK"
    assert bundle["json"]["correlation"]["status"] == "OK"


def test_8_6_no_local_user_paths_in_public_code() -> None:
    """TEST 8.6: No local Windows user paths are exposed in public code or docs."""
    for rel in ["app.py", "README.md"]:
        text = (BASE_DIR / rel).read_text(encoding="utf-8")
        assert "C:\\Users\\" not in text
        assert "C:/Users/" not in text


def test_8_7_pdf_export_from_real_results(tmp_path: Path) -> None:
    """TEST 8.7: PDF export works using real redacted results."""
    bundle = load_investigation_bundle(results_dir=RESULTS_DIR, redact=True)
    risk_df = build_risk_register(bundle)
    pdf_bytes = generate_dashboard_summary_pdf(bundle, risk_df, output_path=tmp_path / "real_summary.pdf")
    assert pdf_bytes.startswith(b"%PDF-")


def test_8_8_original_evidence_unchanged() -> None:
    """TEST 8.8: Original evidence files remain unmodified across all 8 phases."""
    assert calculate_sha256(EVIDENCE_FILES["disk_img"]) == EXPECTED_DISK_SHA256
    assert (
        calculate_sha256(EVIDENCE_FILES["pcap"])
        == "32e692e63c7291cc2ea697f579eebc5ffb4ce10904fc13b7da8e4380dc1903e4"
    )
    assert (
        calculate_sha256(EVIDENCE_FILES["auth_log"])
        == "c68af04453b19584104862623f23a90b15469f71b4105584bc9ab36997c89cf1"
    )
