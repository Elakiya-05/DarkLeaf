"""Generate genuine Phase 4 screenshots for correlation, timeline, MITRE, and Kill Chain."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches

from config.settings import SCREENSHOTS_DIR

BG_COLOR = "#0B132B"
PANEL_COLOR = "#1C2541"
TEXT_COLOR = "#E0E6ED"
CYAN = "#00F5D4"
AMBER = "#FFB703"
RED = "#FF4D6D"
GREEN = "#06D6A0"


def _render_card(
    title: str,
    subtitle: str,
    lines: List[str],
    output_path: Path,
    accent: str = CYAN,
) -> Path:
    fig, ax = plt.subplots(figsize=(13, max(4.8, 1.5 + 0.34 * len(lines))), dpi=150)
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_edgecolor(accent)
        spine.set_linewidth(1.5)

    ax.text(0.02, 0.95, title, transform=ax.transAxes, fontsize=12.5, fontweight="bold", color=accent, va="top", fontfamily="monospace")
    ax.text(0.02, 0.89, subtitle, transform=ax.transAxes, fontsize=9.2, color=AMBER, va="top", fontfamily="monospace")
    ax.text(0.02, 0.82, "\n".join(lines), transform=ax.transAxes, fontsize=8.3, color=TEXT_COLOR, va="top", fontfamily="monospace", linespacing=1.42)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.tight_layout(pad=0.8)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_correlation_screenshots(
    reconstruction: Dict[str, Any],
    output_dir: Path | None = None,
) -> List[Path]:
    """Generate genuine Phase 4 screenshots from verified correlation outputs."""
    target_dir = output_dir or SCREENSHOTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []

    # 1. Correlation Matrix
    corr_lines = [
        "INDICATOR TYPE                 | VALUE                      | CONFIDENCE         | SOURCES",
        "-" * 108,
    ]
    for c in reconstruction["correlations"]:
        corr_lines.append(
            f"{c['indicator_type']:<30s} | {c['observed_value'][:26]:<26s} | {c['confidence']:<18s} | {c['evidence_sources']}"
        )
    generated.append(
        _render_card(
            "PHASE 4.1 — CROSS-PHASE EVIDENCE CORRELATION MATRIX",
            "Correlated from network_analysis.json, ssh_analysis.json, and disk_analysis.json",
            corr_lines,
            target_dir / "phase4_correlation_matrix.png",
            accent=CYAN,
        )
    )

    # 2. Unified Attack Timeline
    tl_lines = [
        "SEQ | TIMESTAMP / WINDOW                  | STAGE                                     | CONFIDENCE | EVIDENCE",
        "-" * 112,
    ]
    for ev in reconstruction["timeline"]:
        tl_lines.append(
            f"{ev['sequence']:<3d} | {ev['timestamp'][:35]:<35s} | {ev['stage'][:41]:<41s} | {ev['confidence']:<10s} | {ev['evidence_file']}"
        )
    generated.append(
        _render_card(
            "PHASE 4.2 — UNIFIED CHRONOLOGICAL ATTACK TIMELINE",
            "Preserves capture epoch vs syslog local time vs un-timestamped disk artifacts",
            tl_lines,
            target_dir / "phase4_attack_timeline.png",
            accent=AMBER,
        )
    )

    # 3. MITRE ATT&CK Mapping
    mitre_lines = [
        "TACTIC               | ID    | TECHNIQUE                                 | CONFIDENCE         | EVIDENCE",
        "-" * 112,
    ]
    for m in reconstruction["mitre_attack"]:
        mitre_lines.append(
            f"{m['tactic']:<20s} | {m['technique_id']:<5s} | {m['technique_name'][:41]:<41s} | {m['confidence']:<18s} | {m['evidence_reference'][:30]}"
        )
    generated.append(
        _render_card(
            "PHASE 4.3 — MITRE ATT&CK MAPPING",
            "Evidence-supported tactics and parent techniques",
            mitre_lines,
            target_dir / "phase4_mitre_mapping.png",
            accent=RED,
        )
    )

    # 4. Cyber Kill Chain Diagram
    stages = [
        ("1. Recon", "10.10.0.50 SYN scan\n(PCAP #1-#24)", GREEN),
        ("2. Access", "backup_svc SSH\n(auth.log L17)", AMBER),
        ("3. PrivEsc", "sudo -> root\n(auth.log L18-L19)", AMBER),
        ("4. Persist", "Root CRON gate.php\n(auth.log L20)", RED),
        ("5. C2", "45.77.201.9 HTTP\n(PCAP #33-#62)", RED),
        ("6. Staging", "?TAGING.TXT list\n(Disk Clus #4)", CYAN),
        ("7. Exfil", "UNVERIFIED\n(No transfer seen)", "#778DA9"),
    ]
    fig, ax = plt.subplots(figsize=(13.5, 4.2), dpi=150)
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    ax.set_xlim(0, len(stages) * 2.1)
    ax.set_ylim(0, 3.0)
    ax.axis("off")
    ax.text(0.1, 2.75, "PHASE 4.4 — OPERATION DARKLEAF CYBER KILL CHAIN", color=CYAN, fontsize=13, fontweight="bold", fontfamily="monospace")

    for i, (title, desc, col) in enumerate(stages):
        x = 0.15 + i * 2.05
        box = patches.FancyBboxPatch((x, 0.7), 1.8, 1.5, boxstyle="round,pad=0.08", facecolor=PANEL_COLOR, edgecolor=col, linewidth=2)
        ax.add_patch(box)
        ax.text(x + 0.9, 1.85, title, ha="center", va="center", color=col, fontsize=10, fontweight="bold", fontfamily="monospace")
        ax.text(x + 0.9, 1.2, desc, ha="center", va="center", color=TEXT_COLOR, fontsize=7.8, fontfamily="monospace")
        if i < len(stages) - 1:
            ax.annotate("", xy=(x + 2.02, 1.45), xytext=(x + 1.83, 1.45), arrowprops=dict(arrowstyle="->", color=CYAN, lw=1.8))

    kc_path = target_dir / "phase4_cyber_kill_chain.png"
    plt.tight_layout(pad=0.5)
    fig.savefig(kc_path, facecolor=BG_COLOR)
    plt.close(fig)
    generated.append(kc_path)

    return generated
