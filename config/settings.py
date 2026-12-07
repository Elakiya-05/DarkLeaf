"""Configuration settings for Operation DarkLeaf."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
PRIVATE_EVIDENCE_DIR = DATA_DIR / "private_evidence"
RESULTS_DIR = BASE_DIR / "results"
SCREENSHOTS_DIR = BASE_DIR / "screenshots"
REPORTS_DIR = BASE_DIR / "reports"
DETECTION_DIR = BASE_DIR / "detection"
DOCS_DIR = BASE_DIR / "docs"
DB_PATH = RESULTS_DIR / "darkleaf_investigation.db"

EVIDENCE_FILES = {
    "pcap": PRIVATE_EVIDENCE_DIR / "evidence_network.pcap",
    "auth_log": PRIVATE_EVIDENCE_DIR / "evidence_auth.log",
    "disk_img": PRIVATE_EVIDENCE_DIR / "evidence_disk.img",
    "challenge_pdf": PRIVATE_EVIDENCE_DIR / "Operation_DarkLeaf_Challenge.pdf",
}

EXPECTED_DISK_SHA256 = (
    "048d855597d5345e58498caa71e8959862c694f38b7392ead7aac342998162de"
)

APP_TITLE = "OPERATION DARKLEAF"
APP_SUBTITLE = "Digital Forensics & Threat Investigation Platform"
PROJECT_CREDIT = "Tekloomy Internship Project by Elakiya Mayilswamy"
