"""Operation DarkLeaf — Digital Forensics & Threat Investigation Platform."""

from __future__ import annotations

from config.settings import APP_SUBTITLE, APP_TITLE, PROJECT_CREDIT

PAGES = [
    "Executive Overview",
    "Network Forensics",
    "SSH Log Analysis",
    "Disk Forensics",
    "Evidence Correlation",
    "Attack Timeline",
    "MITRE ATT&CK Mapping",
    "Risk Assessment",
    "Detection Rules",
    "Incident Response",
    "Report Generation",
]


def main() -> None:
    """Render the 11-page Streamlit cybersecurity investigation dashboard."""
    import streamlit as st

    from dashboard.data_loader import build_risk_register, load_investigation_bundle
    from dashboard.pages_part1 import (
        render_attack_timeline,
        render_disk_forensics,
        render_evidence_correlation,
        render_executive_overview,
        render_network_forensics,
        render_ssh_logs,
    )
    from dashboard.pages_part2 import (
        render_detection_rules,
        render_incident_response,
        render_mitre_attack,
        render_report_generation,
        render_risk_assessment,
    )
    from dashboard.theme import DARK_CSS

    st.set_page_config(
        page_title=APP_TITLE,
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(DARK_CSS, unsafe_allow_html=True)
    st.markdown(
        '<div class="console-banner">'
        '<span class="console-prompt">root@darkleaf-soc:~/forensics#</span> '
        './investigate --case OPERATION_DARKLEAF --mode READ_ONLY --redaction ON<br>'
        f'<span style="color:#33FF66;">// {PROJECT_CREDIT}</span>'
        '</div>',
        unsafe_allow_html=True,
    )

    st.sidebar.title(f">_ {APP_TITLE}")
    st.sidebar.caption(APP_SUBTITLE)
    st.sidebar.markdown(f"**{PROJECT_CREDIT}**")
    selected_page = st.sidebar.radio("CONSOLE MODULES", PAGES)
    st.sidebar.markdown("---")
    st.sidebar.info("[PUBLIC-SAFE MODE] Passwords & flags redacted.")

    @st.cache_data(ttl=60, show_spinner=False)
    def _cached_bundle():
        b = load_investigation_bundle(redact=True)
        r = build_risk_register(b)
        return b, r

    bundle, risk_df = _cached_bundle()

    if selected_page == "Executive Overview":
        render_executive_overview(bundle, risk_df)
    elif selected_page == "Network Forensics":
        render_network_forensics(bundle)
    elif selected_page == "SSH Log Analysis":
        render_ssh_logs(bundle)
    elif selected_page == "Disk Forensics":
        render_disk_forensics(bundle)
    elif selected_page == "Evidence Correlation":
        render_evidence_correlation(bundle)
    elif selected_page == "Attack Timeline":
        render_attack_timeline(bundle)
    elif selected_page == "MITRE ATT&CK Mapping":
        render_mitre_attack(bundle)
    elif selected_page == "Risk Assessment":
        render_risk_assessment(risk_df)
    elif selected_page == "Detection Rules":
        render_detection_rules()
    elif selected_page == "Incident Response":
        render_incident_response()
    elif selected_page == "Report Generation":
        render_report_generation(bundle, risk_df)


if __name__ == "__main__":
    main()
