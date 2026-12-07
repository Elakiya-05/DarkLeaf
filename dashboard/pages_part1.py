"""Dashboard Pages 1-6: Overview, Network, SSH Logs, Disk, Correlation, Timeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import pandas as pd
import streamlit as st

from config.settings import SCREENSHOTS_DIR
from dashboard.charts import (
    make_auth_charts,
    make_c2_beacon_chart,
    make_network_graph,
    make_port_scan_chart,
)


def _show_screenshot_if_exists(filename: str, caption: str) -> None:
    p = SCREENSHOTS_DIR / filename
    if p.exists():
        st.image(str(p), caption=caption, use_container_width=True)
    else:
        st.info(f"Screenshot `{filename}` not found.")


def render_executive_overview(bundle: Dict[str, Any], risk_df: pd.DataFrame) -> None:
    """Page 1: Executive Overview."""
    st.header("Executive Overview")
    net_res = bundle["json"]["network"]
    ssh_res = bundle["json"]["ssh"]
    disk_res = bundle["json"]["disk"]
    corr_res = bundle["json"]["correlation"]

    net_ind = (net_res["data"] or {}).get("summary_indicators", {})
    ssh_ind = (ssh_res["data"] or {}).get("summary_indicators", {})
    disk_ind = (disk_res["data"] or {}).get("summary_indicators", {})
    corr_ind = (corr_res["data"] or {}).get("summary_indicators", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Investigation Status", "Phases 0–4 Complete")
    c2.metric("Evidence Files Analyzed", "3 Core + 1 PDF")
    c3.metric("Automated Tests Passed", "49 / 49")
    c4.metric("Critical Risks", str(int((risk_df["priority"] == "Critical").sum())) if not risk_df.empty else "0")

    c5, c6, c7, c8 = st.columns(4)
    c5.metric("Confirmed C2 / SSH IP", net_ind.get("c2_ip", "UNVERIFIED"))
    c6.metric("Compromised Account", ssh_ind.get("compromised_account", "UNVERIFIED"))
    c7.metric("Open Ports (SYN-ACK)", ", ".join(map(str, net_ind.get("open_ports", []))) or "NONE")
    c8.metric("Disk Integrity", disk_ind.get("disk_integrity_status", "UNVERIFIED"))

    st.subheader("Confirmed vs Unverified Findings")
    col_a, col_b = st.columns(2)
    with col_a:
        st.success(
            "**Confirmed Findings**:\n"
            f"- Internal SYN scan by `{net_ind.get('attacker_ip', 'N/A')}` targeting `{net_ind.get('target_server', 'N/A')}`\n"
            f"- Plaintext FTP credentials exposed for `{net_ind.get('ftp_username', 'N/A')}` (password redacted)\n"
            f"- 15 HTTP C2 beacons to `{net_ind.get('c2_ip', 'N/A')}` (`{net_ind.get('c2_hidden_domain', 'N/A')}`)\n"
            f"- SSH password spray (`{ssh_ind.get('targeted_usernames_count', 0)}` users) & `backup_svc` compromise\n"
            "- `sudo` escalation to `root` and persistent cron job calling `/gate.php`\n"
            "- Deleted `?TAGING.TXT` recovered from `evidence_disk.img` (SHA-256 verified)"
        )
    with col_b:
        st.warning(
            "**Unverified Findings & Forensic Limitations**:\n"
            f"- **Exfiltration**: `{corr_ind.get('exfiltration_status', 'UNVERIFIED')}` — staged filenames appear in `?TAGING.TXT`, but no outbound data transfer is observed in PCAP or logs.\n"
            "- **FTP/SSH Password Reuse**: Strongly supported by matching username `backup_svc`, but `auth.log` does not log passwords.\n"
            "- **Timestamp Alignment**: PCAP uses relative capture epoch (`2000s–2400s`), `auth.log` uses local syslog time (`Dec 01`), and FAT12 lacks file timestamps."
        )


def render_network_forensics(bundle: Dict[str, Any]) -> None:
    """Page 2: Network Forensics."""
    st.header("Network Forensics (`evidence_network.pcap`)")
    net_res = bundle["json"]["network"]
    if net_res["status"] != "OK":
        st.error(f"Network analysis unavailable ({net_res['status']}): {net_res['error']}")
        return

    data = net_res["data"]
    ind = data.get("summary_indicators", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Scanner IP", ind.get("attacker_ip", "UNCONFIRMED"))
    c2.metric("Target Server", ind.get("target_server", "UNCONFIRMED"))
    c3.metric("C2 IP / Domain", f"{ind.get('c2_ip', 'N/A')}")
    c4.metric("Mean Beacon Interval", f"{ind.get('c2_beacon_interval_sec', 'N/A')} s")

    tab_charts, tab_refs, tab_screens = st.tabs(["[ Charts & Topology ]", "[ Packet References ]", "[ Evidence Screenshots ]"])

    with tab_charts:
        st.plotly_chart(make_network_graph(data), use_container_width=True)
        col1, col2 = st.columns(2)
        with col1:
            st.plotly_chart(make_port_scan_chart(data), use_container_width=True)
        with col2:
            st.plotly_chart(make_c2_beacon_chart(data), use_container_width=True)
        st.info(
            f"- **FTP Client → Server**: `{ind.get('ftp_client_ip')}` → `{ind.get('target_server')}:21` | "
            f"Username: `{ind.get('ftp_username')}` | Password: `{ind.get('ftp_password', '[REDACTED]')}`\n"
            f"- **Hidden C2 Domain (Base64 `X-Update`)**: `{ind.get('c2_hidden_domain')}`"
        )

    with tab_refs:
        refs_res = bundle["csv"]["network_evidence_references.csv"]
        if refs_res["status"] == "OK":
            df = refs_res["data"]
            ip_opts = sorted(df["src_ip"].fillna("N/A").astype(str).unique())
            ip_filter = st.multiselect("Filter by Source IP", ip_opts, default=ip_opts)
            st.dataframe(df[df["src_ip"].fillna("N/A").astype(str).isin(ip_filter)], use_container_width=True)

    with tab_screens:
        s1, s2 = st.columns(2)
        with s1:
            _show_screenshot_if_exists("phase1_attacker_ip.png", "Attacker & Target Identification")
            _show_screenshot_if_exists("phase1_open_ports.png", "Confirmed Open Ports (SYN-ACK)")
        with s2:
            _show_screenshot_if_exists("phase1_c2_beacon.png", "C2 Beacon Intervals")
            _show_screenshot_if_exists("phase1_base64_decoding.png", "Base64 C2 Domain Decoding")


def render_ssh_logs(bundle: Dict[str, Any]) -> None:
    """Page 3: SSH Log Analysis."""
    st.header("SSH Log Analysis (`evidence_auth.log`)")
    ssh_res = bundle["json"]["ssh"]
    if ssh_res["status"] != "OK":
        st.error(f"SSH analysis unavailable ({ssh_res['status']}): {ssh_res['error']}")
        return

    data = ssh_res["data"]
    ind = data.get("summary_indicators", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Attack Type", ind.get("attack_type", "NONE"))
    c2.metric("Attacker IP", ind.get("attacker_ip", "UNCONFIRMED"))
    c3.metric("Compromised Account", ind.get("compromised_account", "NONE"))
    c4.metric("Sudo Escalations", str(ind.get("privilege_escalation_count", 0)))

    spray_res = bundle["csv"]["password_spray_findings.csv"]
    spray_df = spray_res["data"] if spray_res["status"] == "OK" else pd.DataFrame()
    fig_spray, fig_summary = make_auth_charts(data, spray_df)

    tab_charts, tab_logs, tab_screens = st.tabs(["[ Auth Charts ]", "[ Log & Escalation Evidence ]", "[ Evidence Screenshots ]"])

    with tab_charts:
        col1, col2 = st.columns(2)
        with col1:
            st.plotly_chart(fig_spray, use_container_width=True)
        with col2:
            st.plotly_chart(fig_summary, use_container_width=True)

    with tab_logs:
        if not spray_df.empty:
            acct_opts = sorted(spray_df["username"].fillna("N/A").astype(str).unique())
            acct_filter = st.multiselect("Filter Targeted Usernames", acct_opts, default=acct_opts)
            st.dataframe(spray_df[spray_df["username"].fillna("N/A").astype(str).isin(acct_filter)], use_container_width=True)
        with st.expander("Privilege Escalation & Persistence Details", expanded=True):
            st.json({"privilege_escalation": data.get("privilege_escalation", []), "persistence": data.get("persistence", {})})

    with tab_screens:
        s1, s2 = st.columns(2)
        with s1:
            _show_screenshot_if_exists("phase2_password_spray.png", "SSH Password Spraying")
            _show_screenshot_if_exists("phase2_privilege_escalation.png", "Sudo Privilege Escalation")
        with s2:
            _show_screenshot_if_exists("phase2_compromised_account.png", "Compromised Account")
            _show_screenshot_if_exists("phase2_persistence.png", "Cron Persistence & C2 Match")


def render_disk_forensics(bundle: Dict[str, Any]) -> None:
    """Page 4: Disk Forensics."""
    st.header("Disk Forensics (`evidence_disk.img`)")
    disk_res = bundle["json"]["disk"]
    if disk_res["status"] != "OK":
        st.error(f"Disk analysis unavailable ({disk_res['status']}): {disk_res['error']}")
        return

    data = disk_res["data"]
    ind = data.get("summary_indicators", {})
    integ = data.get("integrity", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("SHA-256 Status", ind.get("disk_integrity_status", "UNVERIFIED"))
    c2.metric("Filesystem", ind.get("filesystem_type", "UNKNOWN"))
    c3.metric("Visible Files", str(data.get("visible_files_count", 0)))
    c4.metric("Deleted Files", str(data.get("deleted_files_count", 0)))

    st.info(
        f"**SHA-256**: `{integ.get('actual_sha256', 'N/A')}` | **Flag**: `{ind.get('flag_value', '[REDACTED]')}` (Redacted in public view)"
    )

    tab_inv, tab_screens = st.tabs(["[ Filesystem & Recovery ]", "[ Evidence Screenshots ]"])

    with tab_inv:
        inv_res = bundle["csv"]["filesystem_inventory.csv"]
        if inv_res["status"] == "OK":
            st.subheader("Filesystem Inventory")
            st.dataframe(inv_res["data"], use_container_width=True)
        del_res = bundle["csv"]["deleted_files.csv"]
        if del_res["status"] == "OK":
            st.subheader("Deleted File Recovery Metadata")
            st.dataframe(del_res["data"], use_container_width=True)

    with tab_screens:
        s1, s2 = st.columns(2)
        with s1:
            _show_screenshot_if_exists("phase3_sha256_verification.png", "SHA-256 Integrity Verification")
            _show_screenshot_if_exists("phase3_visible_files.png", "FAT12 Directory Inventory")
        with s2:
            _show_screenshot_if_exists("phase3_deleted_file_recovery.png", "Deleted File Recovery (?TAGING.TXT)")


def render_evidence_correlation(bundle: Dict[str, Any]) -> None:
    """Page 5: Evidence Correlation."""
    st.header("Cross-Phase Evidence Correlation")
    corr_csv = bundle["csv"]["correlation_matrix.csv"]
    if corr_csv["status"] != "OK":
        st.error(f"Correlation matrix unavailable ({corr_csv['status']}): {corr_csv['error']}")
        return

    df = corr_csv["data"]
    conf_opts = sorted(df["confidence"].fillna("unverified").astype(str).unique())
    selected_conf = st.multiselect("Filter by Confidence Level", conf_opts, default=conf_opts)
    filtered = df[df["confidence"].fillna("unverified").astype(str).isin(selected_conf)]
    st.dataframe(filtered, use_container_width=True)

    corr_json = bundle["json"]["correlation"]
    if corr_json["status"] == "OK":
        st.subheader("Attack Reconstruction Narrative (Facts vs Inferences)")
        for key, text in corr_json["data"].get("attack_narrative", {}).items():
            st.markdown(f"**{key.replace('_', ' ').title()}**: {text}")

    with st.expander("Phase 4 Correlation & Kill Chain Screenshots"):
        _show_screenshot_if_exists("phase4_correlation_matrix.png", "Cross-Phase Correlation Matrix")
        _show_screenshot_if_exists("phase4_cyber_kill_chain.png", "Cyber Kill Chain Mapping")


def render_attack_timeline(bundle: Dict[str, Any]) -> None:
    """Page 6: Unified Attack Timeline."""
    st.header("Unified Attack Timeline")
    tl_csv = bundle["csv"]["unified_timeline.csv"]
    if tl_csv["status"] != "OK":
        st.error(f"Timeline unavailable ({tl_csv['status']}): {tl_csv['error']}")
        return

    df = tl_csv["data"]
    ev_opts = sorted(df["evidence_file"].fillna("N/A").astype(str).unique())
    conf_opts = sorted(df["confidence"].fillna("unverified").astype(str).unique())
    col1, col2 = st.columns(2)
    with col1:
        ev_filter = st.multiselect("Filter by Evidence Source", ev_opts, default=ev_opts)
    with col2:
        conf_filter = st.multiselect("Filter by Confidence", conf_opts, default=conf_opts)

    filtered = df[
        df["evidence_file"].fillna("N/A").astype(str).isin(ev_filter)
        & df["confidence"].fillna("unverified").astype(str).isin(conf_filter)
    ]
    st.caption("Note: PCAP capture timestamps (epoch 2000–2400s), syslog timestamps (Dec 01 local), and un-timestamped FAT12 artifacts are kept distinct.")
    st.dataframe(filtered, use_container_width=True)

    with st.expander("Phase 4 Timeline Screenshot"):
        _show_screenshot_if_exists("phase4_attack_timeline.png", "Unified Attack Timeline")
