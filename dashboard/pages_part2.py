"""Dashboard Pages 7-11: MITRE ATT&CK, Risk, Detection Rules, IR, and Report Generation."""

from __future__ import annotations

from typing import Any, Dict

import pandas as pd
import streamlit as st
import yaml

from config.settings import DETECTION_DIR, REPORTS_DIR
from dashboard.charts import make_mitre_chart, make_risk_chart
from src.reporting.pdf_generator import generate_dashboard_summary_pdf


def render_mitre_attack(bundle: Dict[str, Any]) -> None:
    """Page 7: MITRE ATT&CK Mapping."""
    st.header("MITRE ATT&CK Mapping")
    mitre_csv = bundle["csv"]["mitre_attack_mapping.csv"]
    if mitre_csv["status"] != "OK":
        st.error(f"MITRE mapping unavailable ({mitre_csv['status']}): {mitre_csv['error']}")
        return

    df = mitre_csv["data"]
    tactics = sorted(df["tactic"].fillna("Unknown").astype(str).unique())
    selected_tactics = st.multiselect("Filter by MITRE Tactic", tactics, default=tactics)
    filtered = df[df["tactic"].fillna("Unknown").astype(str).isin(selected_tactics)]

    st.plotly_chart(make_mitre_chart(filtered), use_container_width=True)
    st.dataframe(filtered, use_container_width=True)


def render_risk_assessment(risk_df: pd.DataFrame) -> None:
    """Page 8: Risk Assessment."""
    st.header("Prioritized Risk Assessment")
    if risk_df.empty:
        st.warning("Risk register could not be computed.")
        return

    st.plotly_chart(make_risk_chart(risk_df), use_container_width=True)
    st.dataframe(risk_df, use_container_width=True)
    st.info(
        "**Single Most Important Control**: Enforce **SSH key-only authentication + MFA** and disable plaintext FTP, "
        "which eliminates both the initial credential exposure and the password-spray entry vector."
    )


def render_detection_rules() -> None:
    """Page 9: Detection Rules (Sigma)."""
    st.header("Detection Engineering (Sigma Rule)")
    rule_path = DETECTION_DIR / "darkleaf_password_spray.yml"
    if not rule_path.exists():
        st.warning(f"Sigma rule file not found: {rule_path}")
        return

    raw_yaml = rule_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw_yaml)
    st.subheader(parsed.get("title", "Sigma Rule"))
    st.caption(parsed.get("description", ""))
    st.code(raw_yaml, language="yaml")
    st.success(
        "**Detection Logic**: Correlates `Failed password for` events in `sshd` logs when a single `src_ip` "
        "targets `>= 5` distinct `username` values within `60s`."
    )


def render_incident_response() -> None:
    """Page 10: Incident Response Playbook."""
    st.header("Incident Response Playbook — Operation DarkLeaf")
    stages = {
        "1. Preparation": "Ensure centralized syslog forwarding, PCAP retention, SSH key-only policies, and forensic imaging readiness.",
        "2. Identification": "Triage password-spray alerts (`45.77.201.9`), correlate compromised `backup_svc` sessions, and verify disk hashes.",
        "3. Containment": "Block `45.77.201.9` and `update.darkleaf-c2.net` at firewall/DNS; isolate `10.10.0.12` and `appserver01`; lock `backup_svc`.",
        "4. Eradication": "After forensic preservation, remove malicious root crontab (`curl ... gate.php | bash`), revoke SSH keys, and rotate credentials.",
        "5. Recovery": "Rebuild/verify system integrity, migrate FTP (`port 21`) to SFTP, and enforce least-privilege sudoers.",
        "6. Lessons Learned": "Conduct root-cause review, tune Sigma password-spray correlation rules, and monitor for repeat C2 beacons.",
    }
    for stage, desc in stages.items():
        with st.expander(stage, expanded=True):
            st.write(desc)


def render_report_generation(bundle: Dict[str, Any], risk_df: pd.DataFrame) -> None:
    """Page 11: Report Generation."""
    st.header("Forensic Report Generation & Sanitized Export")
    st.write(
        "Generate a sanitized executive & technical PDF summary directly from the verified Phase 1–4 results "
        "(plaintext passwords and sensitive flags are redacted)."
    )

    if st.button("Generate Sanitized PDF Summary", type="primary"):
        out_pdf = REPORTS_DIR / "Operation_DarkLeaf_Dashboard_Summary.pdf"
        pdf_bytes = generate_dashboard_summary_pdf(bundle, risk_df, output_path=out_pdf)
        st.session_state["generated_pdf_bytes"] = pdf_bytes
        st.success(f"PDF generated ({len(pdf_bytes):,} bytes).")

    if "generated_pdf_bytes" in st.session_state:
        st.download_button(
            label="Download PDF Report",
            data=st.session_state["generated_pdf_bytes"],
            file_name="Operation_DarkLeaf_Dashboard_Summary.pdf",
            mime="application/pdf",
        )
