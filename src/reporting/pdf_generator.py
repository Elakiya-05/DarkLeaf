"""ReportLab PDF summary exporter for the Operation DarkLeaf dashboard."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_dashboard_summary_pdf(
    bundle: Dict[str, Any],
    risk_df: Any,
    output_path: Optional[Path] = None,
) -> bytes:
    """Generate a sanitized PDF summary report from verified Phase 1-4 findings."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=45,
        leftMargin=45,
        topMargin=50,
        bottomMargin=45,
        title="Operation DarkLeaf — Investigation Summary",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DarkLeafTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0B132B"),
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "DarkLeafH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1C2541"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = styles["BodyText"]

    net = (bundle.get("json", {}).get("network", {}).get("data") or {}).get("summary_indicators", {})
    ssh = (bundle.get("json", {}).get("ssh", {}).get("data") or {}).get("summary_indicators", {})
    disk = (bundle.get("json", {}).get("disk", {}).get("data") or {}).get("summary_indicators", {})
    corr = bundle.get("json", {}).get("correlation", {}).get("data") or {}

    story = [
        Paragraph("OPERATION DARKLEAF — FORENSIC INVESTIGATION SUMMARY", title_style),
        Paragraph(
            f"Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | "
            "Sanitized Dashboard Export (Sensitive credentials & flags redacted)",
            body_style,
        ),
        Spacer(1, 12),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(
            f"Confirmed C2 / SSH Attacker IP: <b>{net.get('c2_ip', 'UNVERIFIED')}</b> | "
            f"Internal Scanner: <b>{net.get('attacker_ip', 'UNVERIFIED')}</b> | "
            f"Compromised Account: <b>{ssh.get('compromised_account', 'UNVERIFIED')}</b> | "
            f"Disk Integrity: <b>{disk.get('disk_integrity_status', 'UNVERIFIED')}</b> | "
            f"Exfiltration Status: <b>{corr.get('summary_indicators', {}).get('exfiltration_status', 'UNVERIFIED')}</b>.",
            body_style,
        ),
        Spacer(1, 8),
        Paragraph("2. Key Findings Across Phases 1–3", h2_style),
    ]

    findings_table_data = [
        ["Phase", "Key Indicator", "Verified Value (Sanitized)"],
        ["Phase 1 (Network)", "Attacker / Target", f"{net.get('attacker_ip', 'N/A')} -> {net.get('target_server', 'N/A')}"],
        ["Phase 1 (Network)", "Open Ports (SYN-ACK)", str(net.get("open_ports", []))],
        ["Phase 1 (Network)", "FTP User / C2 Domain", f"{net.get('ftp_username', 'N/A')} / {net.get('c2_hidden_domain', 'N/A')}"],
        ["Phase 2 (SSH Logs)", "Password Spray / Account", f"{ssh.get('targeted_usernames_count', 0)} users / {ssh.get('compromised_account', 'N/A')}"],
        ["Phase 2 (SSH Logs)", "Privilege Esc / Cron C2", f"{ssh.get('privilege_escalation_count', 0)} sudo events / {ssh.get('c2_ip_matches_phase1', [])}"],
        ["Phase 3 (Disk)", "Filesystem / Staged Files", f"{disk.get('filesystem_type', 'N/A')} / {disk.get('staged_files', [])}"],
    ]
    tbl = Table(findings_table_data, colWidths=[115, 145, 250])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1C2541")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 10))

    # Timeline summary
    tl_csv = bundle.get("csv", {}).get("unified_timeline.csv", {})
    if tl_csv.get("status") == "OK" and not tl_csv["data"].empty:
        story.append(Paragraph("3. Unified Attack Timeline", h2_style))
        tl_rows = [["Seq", "Timestamp", "Stage", "Confidence"]]
        for _, row in tl_csv["data"].iterrows():
            tl_rows.append(
                [
                    str(row["sequence"]),
                    str(row["timestamp"])[:28],
                    str(row["stage"])[:34],
                    str(row["confidence"]),
                ]
            )
        tl_tbl = Table(tl_rows, colWidths=[35, 160, 225, 90])
        tl_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1C2541")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(tl_tbl)
        story.append(Spacer(1, 10))

    # MITRE ATT&CK
    mitre_csv = bundle.get("csv", {}).get("mitre_attack_mapping.csv", {})
    if mitre_csv.get("status") == "OK" and not mitre_csv["data"].empty:
        story.append(Paragraph("4. MITRE ATT&CK Mapping", h2_style))
        m_rows = [["Tactic", "ID", "Technique", "Confidence"]]
        for _, row in mitre_csv["data"].iterrows():
            m_rows.append(
                [
                    str(row["tactic"]),
                    str(row["technique_id"]),
                    str(row["technique_name"])[:38],
                    str(row["confidence"]),
                ]
            )
        m_tbl = Table(m_rows, colWidths=[115, 55, 245, 95])
        m_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1C2541")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(m_tbl)
        story.append(Spacer(1, 10))

    # Risk Register
    if risk_df is not None and not risk_df.empty:
        story.append(Paragraph("5. Prioritized Risk Register & Recommendations", h2_style))
        r_rows = [["ID", "Finding", "Score", "Priority", "Mitigation"]]
        for _, row in risk_df.iterrows():
            r_rows.append(
                [
                    str(row["risk_id"]),
                    str(row["finding"])[:42],
                    str(row["risk_score"]),
                    str(row["priority"]),
                    str(row["mitigation"])[:52],
                ]
            )
        r_tbl = Table(r_rows, colWidths=[50, 155, 40, 55, 210])
        r_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1C2541")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(r_tbl)

    doc.build(story)
    pdf_bytes = buf.getvalue()
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(pdf_bytes)
    return pdf_bytes
