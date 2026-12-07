"""Generate genuine forensic evidence screenshots from parsed Phase 2 SSH log findings."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from config.settings import SCREENSHOTS_DIR

BG_COLOR = "#0B132B"
PANEL_COLOR = "#1C2541"
TEXT_COLOR = "#E0E6ED"
CYAN = "#00F5D4"
AMBER = "#FFB703"
RED = "#FF4D6D"
GREEN = "#06D6A0"


def _render_log_card(
    title: str,
    subtitle: str,
    lines: List[str],
    output_path: Path,
    accent: str = CYAN,
) -> Path:
    """Render a dark-themed log forensic evidence panel as a PNG screenshot."""
    fig, ax = plt.subplots(figsize=(12, max(4.2, 1.4 + 0.34 * len(lines))), dpi=150)
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_edgecolor(accent)
        spine.set_linewidth(1.5)

    ax.text(
        0.02, 0.95, title, transform=ax.transAxes,
        fontsize=12.5, fontweight="bold", color=accent, va="top", fontfamily="monospace",
    )
    ax.text(
        0.02, 0.89, subtitle, transform=ax.transAxes,
        fontsize=9.2, color=AMBER, va="top", fontfamily="monospace",
    )
    ax.text(
        0.02, 0.82, "\n".join(lines), transform=ax.transAxes,
        fontsize=8.6, color=TEXT_COLOR, va="top", fontfamily="monospace", linespacing=1.42,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.tight_layout(pad=0.8)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_log_screenshots(
    analysis: Dict[str, Any],
    events: List[Dict[str, Any]],
    output_dir: Path | None = None,
) -> List[Path]:
    """Generate all 4 Phase 2 evidence screenshots with exact log line references."""
    target_dir = output_dir or SCREENSHOTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []

    sprays = analysis.get("password_spray", [])
    primary_spray = sprays[0] if sprays else None
    comp_list = analysis.get("compromised_accounts", [])
    primary_comp = comp_list[0] if comp_list else None
    escalations = analysis.get("privilege_escalation", [])
    persistence = analysis.get("persistence", {})

    # 1. Password Spray
    if primary_spray:
        spray_lines = [
            f"Attacker IP     : {primary_spray['attacker_ip']}",
            f"Classification  : {primary_spray['attack_type']}",
            f"Window          : {primary_spray['first_attempt_timestamp']} -> {primary_spray['last_attempt_timestamp']} ({primary_spray['duration_seconds']}s)",
            f"Unique Accounts : {primary_spray['unique_usernames_count']} ({', '.join(primary_spray['targeted_usernames'])})",
            "-" * 92,
        ]
        for ev in events:
            if ev["line_number"] in primary_spray["line_numbers"]:
                spray_lines.append(f"L{ev['line_number']:02d} | {ev['raw_line']}")
        generated.append(
            _render_log_card(
                "PHASE 2.1 — SSH PASSWORD SPRAYING DETECTION",
                "Parsed from evidence_auth.log (10 distinct usernames, 1 attempt each)",
                spray_lines,
                target_dir / "phase2_password_spray.png",
                accent=RED,
            )
        )

    # 2. Compromised Account
    if primary_comp:
        lines = [
            f"Compromised Account : {primary_comp['username']}",
            f"Source IP           : {primary_comp['source_ip']} (Port {primary_comp['port']})",
            f"Timestamp           : {primary_comp['timestamp']}",
            f"Auth Method         : {primary_comp['auth_method']}",
            f"Prior Failed Logins : {primary_comp['prior_failed_attempts_from_ip']} (from same spray IP)",
            f"FTP Correlation     : {analysis['ftp_correlation']['note']}",
            "-" * 92,
            f"L{primary_comp['line_number']:02d} | {primary_comp['raw_line']}",
        ]
        generated.append(
            _render_log_card(
                "PHASE 2.2 — COMPROMISED ACCOUNT VERIFICATION",
                "Successful password login immediately following password spray",
                lines,
                target_dir / "phase2_compromised_account.png",
                accent=AMBER,
            )
        )

    # 3. Privilege Escalation
    if escalations:
        lines = [
            f"Escalation Events : {len(escalations)} sudo transitions to root",
            "-" * 92,
        ]
        for esc in escalations:
            lines.append(f"L{esc['line_number']:02d} | {esc['raw_line']}")
        generated.append(
            _render_log_card(
                "PHASE 2.3 — PRIVILEGE ESCALATION (SUDO TO ROOT)",
                "Interactive root shell (/bin/bash) followed by root crontab edit",
                lines,
                target_dir / "phase2_privilege_escalation.png",
                accent=RED,
            )
        )

    # 4. Persistence
    if persistence.get("persistence_detected"):
        lines = [
            f"External C2 IPs : {persistence['external_ips']}",
            f"Phase 1 Match   : {persistence['c2_correlation_matches']} (matches Phase 1 C2 IP)",
            "-" * 92,
        ]
        for cm in persistence.get("cron_modifications", []):
            lines.append(f"L{cm['line_number']:02d} | {cm['raw_line']}")
        for ce in persistence.get("cron_executions", []):
            lines.append(f"L{ce['line_number']:02d} | {ce['raw_line']}")
        generated.append(
            _render_log_card(
                "PHASE 2.4 — CRON PERSISTENCE & C2 PAYLOAD RETRIEVAL",
                "Scheduled root cron job executing curl | bash from 45.77.201.9",
                lines,
                target_dir / "phase2_persistence.png",
                accent=CYAN,
            )
        )

    return generated
