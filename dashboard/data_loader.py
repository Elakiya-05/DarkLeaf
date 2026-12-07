"""Data loader, schema validator, and sensitive-data redactor for the Dashboard."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from config.settings import RESULTS_DIR

FLAG_RE = re.compile(r"FLAG\{[^}\r\n]+\}")
PASS_RE = re.compile(r"(PASS\s+)\S+", re.IGNORECASE)

REQUIRED_CSV_SCHEMAS: Dict[str, List[str]] = {
    "network_findings.csv": ["category", "indicator", "target", "details", "packet_range", "confidence"],
    "network_evidence_references.csv": [
        "finding_type", "packet_number", "timestamp_utc", "src_ip", "dst_ip", "dst_port", "detail"
    ],
    "password_spray_findings.csv": [
        "line_number", "timestamp", "attacker_ip", "username", "port", "event_type"
    ],
    "filesystem_inventory.csv": [
        "entry_index", "filename", "status", "attributes_hex", "start_cluster", "size_bytes"
    ],
    "deleted_files.csv": [
        "original_entry", "recovered_filename", "recovery_status", "size_bytes", "sha256"
    ],
    "correlation_matrix.csv": [
        "indicator_type", "observed_value", "evidence_sources", "evidence_references", "confidence"
    ],
    "unified_timeline.csv": [
        "sequence", "timestamp", "stage", "source_ip", "destination_ip", "description", "evidence_file", "confidence"
    ],
    "mitre_attack_mapping.csv": [
        "tactic", "technique_id", "technique_name", "evidence_reference", "reasoning", "confidence"
    ],
}


def redact_text(text: str) -> str:
    """Redact FLAG{...} and FTP PASS values from text for safe public display."""
    if not isinstance(text, str):
        return text
    cleaned = FLAG_RE.sub("FLAG{[REDACTED]}", text)
    cleaned = PASS_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


def redact_sensitive_fields(obj: Any) -> Any:
    """Recursively redact passwords and flags from loaded JSON structures."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = k.lower()
            if kl in ("password", "ftp_password", "flag_value") and v not in (None, "", "UNAVAILABLE", "NOT FOUND"):
                out[k] = "[REDACTED]"
            elif kl == "flags" and isinstance(v, list):
                out[k] = ["[REDACTED]" for _ in v]
            else:
                out[k] = redact_sensitive_fields(v)
        return out
    if isinstance(obj, list):
        return [redact_sensitive_fields(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def load_json_safe(
    path: Path,
    redact: bool = True,
) -> Dict[str, Any]:
    """Load and validate a JSON analysis file without crashing on missing or malformed input."""
    target = Path(path)
    if not target.exists():
        return {"status": "MISSING", "data": None, "error": f"File not found: {target.name}"}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"status": "MALFORMED", "data": None, "error": f"Expected JSON object in {target.name}"}
        data = redact_sensitive_fields(raw) if redact else raw
        return {"status": "OK", "data": data, "error": None}
    except (json.JSONDecodeError, OSError) as exc:
        return {"status": "MALFORMED", "data": None, "error": f"Invalid JSON in {target.name}: {exc}"}


def load_csv_safe(
    path: Path,
    required_columns: Optional[List[str]] = None,
    redact: bool = True,
) -> Dict[str, Any]:
    """Load and schema-validate a CSV file without crashing on missing/malformed files."""
    target = Path(path)
    if not target.exists():
        return {"status": "MISSING", "data": pd.DataFrame(), "error": f"File not found: {target.name}"}
    try:
        df = pd.read_csv(target)
    except Exception as exc:
        return {"status": "MALFORMED", "data": pd.DataFrame(), "error": f"Failed to parse {target.name}: {exc}"}

    if required_columns:
        missing_cols = [c for c in required_columns if c not in df.columns]
        if missing_cols:
            return {
                "status": "MALFORMED",
                "data": pd.DataFrame(),
                "error": f"Missing required columns in {target.name}: {missing_cols}",
            }

    if redact and not df.empty:
        for col in df.select_dtypes(include=["object", "string"]).columns:
            df[col] = df[col].astype(str).map(redact_text)

    return {"status": "OK", "data": df, "error": None}


def load_investigation_bundle(
    results_dir: Optional[Path] = None,
    redact: bool = True,
) -> Dict[str, Any]:
    """Load all Phase 1-4 outputs with schema validation and sensitive-data redaction."""
    rdir = Path(results_dir) if results_dir else RESULTS_DIR

    json_files = {
        "manifest": "evidence_manifest.json",
        "network": "network_analysis.json",
        "ssh": "ssh_analysis.json",
        "disk": "disk_analysis.json",
        "correlation": "attack_reconstruction.json",
    }
    bundle: Dict[str, Any] = {"json": {}, "csv": {}, "results_dir": str(rdir)}

    for key, fname in json_files.items():
        bundle["json"][key] = load_json_safe(rdir / fname, redact=redact)

    for fname, cols in REQUIRED_CSV_SCHEMAS.items():
        bundle["csv"][fname] = load_csv_safe(rdir / fname, required_columns=cols, redact=redact)

    return bundle


def build_risk_register(bundle: Dict[str, Any]) -> pd.DataFrame:
    """Derive a prioritized risk register from verified Phase 1-4 findings."""
    net = bundle["json"]["network"].get("data") or {}
    ssh = bundle["json"]["ssh"].get("data") or {}
    disk = bundle["json"]["disk"].get("data") or {}

    net_ind = net.get("summary_indicators", {})
    ssh_ind = ssh.get("summary_indicators", {})
    disk_ind = disk.get("summary_indicators", {})

    risks = [
        {
            "risk_id": "RISK-01",
            "finding": f"Password-based SSH exposed to external spraying ({ssh_ind.get('attacker_ip', 'UNVERIFIED')})",
            "likelihood": 5,
            "impact": 5,
            "risk_score": 25,
            "priority": "Critical",
            "evidence_ref": "evidence_auth.log Lines #7-#17",
            "mitigation": "Disable SSH password authentication; enforce public-key + MFA + fail2ban/rate-limiting.",
        },
        {
            "risk_id": "RISK-02",
            "finding": f"Unrestricted sudo-to-root & crontab access for '{ssh_ind.get('compromised_account', 'UNVERIFIED')}'",
            "likelihood": 4,
            "impact": 5,
            "risk_score": 20,
            "priority": "Critical",
            "evidence_ref": "evidence_auth.log Lines #18-#20",
            "mitigation": "Apply least-privilege sudoers rules; prohibit service accounts from interactive shells and crontab.",
        },
        {
            "risk_id": "RISK-03",
            "finding": f"Outbound C2 beaconing & cron payload execution to {net_ind.get('c2_ip', 'UNVERIFIED')}",
            "likelihood": 4,
            "impact": 5,
            "risk_score": 20,
            "priority": "Critical",
            "evidence_ref": "evidence_network.pcap Pkts #33-#62; auth.log Line #20",
            "mitigation": "Block C2 IP/domain at perimeter firewall & DNS sinkhole; restrict outbound HTTP from servers.",
        },
        {
            "risk_id": "RISK-04",
            "finding": f"Cleartext FTP credential exposure for '{net_ind.get('ftp_username', 'UNAVAILABLE')}'",
            "likelihood": 4,
            "impact": 4,
            "risk_score": 16,
            "priority": "High",
            "evidence_ref": "evidence_network.pcap Pkts #29-#32",
            "mitigation": "Decommission cleartext FTP (port 21); migrate to SFTP/FTPS and rotate exposed credentials.",
        },
        {
            "risk_id": "RISK-05",
            "finding": f"Sensitive files listed in deleted staging artifact ({', '.join(disk_ind.get('staged_files', [])) or 'N/A'})",
            "likelihood": 3,
            "impact": 5,
            "risk_score": 15,
            "priority": "High",
            "evidence_ref": "evidence_disk.img ?TAGING.TXT (Cluster #4)",
            "mitigation": "Audit shared drive access controls, encrypt sensitive archives, and enable DLP/egress monitoring.",
        },
        {
            "risk_id": "RISK-06",
            "finding": f"Internal port scanning & unencrypted service exposure ({net_ind.get('open_ports', [])})",
            "likelihood": 3,
            "impact": 3,
            "risk_score": 9,
            "priority": "Medium",
            "evidence_ref": "evidence_network.pcap Pkts #1-#24",
            "mitigation": "Implement host-based firewalling, network segmentation, and close unused ports (FTP/SMB).",
        },
    ]
    return pd.DataFrame(risks)
