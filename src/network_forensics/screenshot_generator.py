"""Generate genuine forensic evidence screenshots from parsed Phase 1 PCAP findings."""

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


def _render_terminal_card(
    title: str,
    subtitle: str,
    lines: List[str],
    output_path: Path,
    accent: str = CYAN,
) -> Path:
    """Render a crisp dark-themed forensic evidence panel as a PNG screenshot."""
    fig, ax = plt.subplots(figsize=(11, max(4.5, 1.5 + 0.34 * len(lines))), dpi=150)
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_edgecolor(accent)
        spine.set_linewidth(1.5)

    ax.text(
        0.02,
        0.95,
        title,
        transform=ax.transAxes,
        fontsize=13,
        fontweight="bold",
        color=accent,
        va="top",
        fontfamily="monospace",
    )
    ax.text(
        0.02,
        0.89,
        subtitle,
        transform=ax.transAxes,
        fontsize=9.5,
        color=AMBER,
        va="top",
        fontfamily="monospace",
    )

    body = "\n".join(lines)
    ax.text(
        0.02,
        0.82,
        body,
        transform=ax.transAxes,
        fontsize=9.2,
        color=TEXT_COLOR,
        va="top",
        fontfamily="monospace",
        linespacing=1.42,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.tight_layout(pad=0.8)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_network_screenshots(
    analysis: Dict[str, Any],
    packets: List[Dict[str, Any]],
    output_dir: Path | None = None,
) -> List[Path]:
    """Generate all 6 Phase 1 evidence screenshots directly from verified PCAP data."""
    target_dir = output_dir or SCREENSHOTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []

    scanners = analysis.get("port_scan", {}).get("scanners", [])
    primary_scan = scanners[0] if scanners else None
    ftp_list = analysis.get("ftp_credentials", [])
    primary_ftp = ftp_list[0] if ftp_list else None
    c2_list = analysis.get("c2_beacons", [])
    primary_c2 = c2_list[0] if c2_list else None

    # 1. Attacker IP
    if primary_scan:
        lines = [
            f"Evidence Source : evidence_network.pcap (Packets {primary_scan['start_packet']}..{primary_scan['end_packet']})",
            f"Attacker IP     : {primary_scan['attacker_ip']}",
            f"Target Server   : {primary_scan['target_ip']}",
            f"Total SYN Probes: {primary_scan['total_syn_probes']}",
            f"Scan Window     : {primary_scan['start_timestamp_epoch']:.6f}s -> {primary_scan['end_timestamp_epoch']:.6f}s",
            "-" * 78,
            "Sample SYN Probe Packets:",
        ]
        for p in primary_scan["probes"][:6]:
            lines.append(
                f"  Pkt #{p['syn_packet']:2d} | {primary_scan['attacker_ip']}:{p['src_port']:<5d} -> "
                f"{primary_scan['target_ip']}:{p['dst_port']:<4d} ({p['service']:<11s}) | {p['status']}"
            )
        generated.append(
            _render_terminal_card(
                "PHASE 1.1 — ATTACKER & TARGET IDENTIFICATION",
                "Parsed directly from evidence_network.pcap via Scapy",
                lines,
                target_dir / "phase1_attacker_ip.png",
                accent=RED,
            )
        )

    # 2. Port Scan Chart
    if primary_scan:
        probes = primary_scan["probes"]
        ports = [f"{p['dst_port']}/{p['service']}" for p in probes]
        colors = [GREEN if p["status"] == "OPEN" else RED for p in probes]
        pkt_nums = [p["syn_packet"] for p in probes]

        fig, ax = plt.subplots(figsize=(11, 5.2), dpi=150)
        fig.patch.set_facecolor(BG_COLOR)
        ax.set_facecolor(PANEL_COLOR)
        bars = ax.barh(ports, pkt_nums, color=colors, edgecolor="#0B132B", height=0.65)
        ax.invert_yaxis()
        ax.set_xlabel("SYN Probe Packet Number", color=TEXT_COLOR, fontsize=10)
        ax.set_title(
            f"PHASE 1.1/1.2 — TCP SYN PORT SCAN ({primary_scan['attacker_ip']} -> {primary_scan['target_ip']})",
            color=CYAN,
            fontsize=12,
            fontweight="bold",
            pad=12,
        )
        ax.tick_params(colors=TEXT_COLOR, labelsize=9)
        for spine in ax.spines.values():
            spine.set_edgecolor("#3A506B")
        for bar, probe in zip(bars, probes):
            ax.text(
                bar.get_width() + 0.3,
                bar.get_y() + bar.get_height() / 2,
                f"Pkt #{probe['syn_packet']} -> {probe['status']} (Resp #{probe['response_packet']})",
                va="center",
                color=GREEN if probe["status"] == "OPEN" else TEXT_COLOR,
                fontsize=8.5,
                fontfamily="monospace",
            )
        ax.set_xlim(0, max(pkt_nums) + 12)
        out_scan = target_dir / "phase1_port_scan.png"
        plt.tight_layout()
        fig.savefig(out_scan, facecolor=BG_COLOR)
        plt.close(fig)
        generated.append(out_scan)

    # 3. Open Ports
    if primary_scan:
        lines = [
            f"Target Server : {primary_scan['target_ip']}",
            f"Confirmed Open: {len(primary_scan['open_ports'])} ports (verified by SYN-ACK replies)",
            "-" * 78,
            "PORT   | SERVICE | SYN PKT | SYN-ACK PKT | TIMESTAMP (EPOCH)",
            "-" * 78,
        ]
        for op in primary_scan["open_ports"]:
            lines.append(
                f"{op['port']:<6d} | {op['service']:<7s} | #{op['syn_packet']:<6d} | #{op['syn_ack_packet']:<10d} | {op['timestamp']:.6f}"
            )
        generated.append(
            _render_terminal_card(
                "PHASE 1.2 — CONFIRMED OPEN PORTS (SYN-ACK EVIDENCE)",
                "Only ports returning TCP flags=SA are marked OPEN",
                lines,
                target_dir / "phase1_open_ports.png",
                accent=GREEN,
            )
        )

    # 4. FTP Credentials
    if primary_ftp:
        ftp_pkts = [
            p
            for p in packets
            if p.get("protocol") == "TCP"
            and (p.get("src_port") == 21 or p.get("dst_port") == 21)
            and p.get("payload_text")
        ]
        lines = [
            f"Client -> Server : {primary_ftp['client_ip']}:{primary_ftp['client_port']} -> {primary_ftp['server_ip']}:21",
            f"Extracted User   : {primary_ftp['username']} (Packet #{primary_ftp['user_packet']})",
            f"Extracted Pass   : {primary_ftp['password']} (Packet #{primary_ftp['pass_packet']})",
            f"Login Status     : {'230 Login successful' if primary_ftp['login_success'] else 'Failed'} (Packet #{primary_ftp['response_packet']})",
            "-" * 78,
            "Reconstructed FTP Control Stream:",
        ]
        for fp in ftp_pkts:
            direction = "S->C" if fp["src_port"] == 21 else "C->S"
            lines.append(f"  Pkt #{fp['packet_number']:2d} [{direction}] {fp['payload_text'].strip()}")
        generated.append(
            _render_terminal_card(
                "PHASE 1.3 — PLAINTEXT FTP CREDENTIAL EXTRACTION",
                "Sensitive forensic evidence — redact before public sharing",
                lines,
                target_dir / "phase1_ftp_credentials.png",
                accent=AMBER,
            )
        )

    # 5. C2 Beacon
    if primary_c2:
        deltas = primary_c2["interval_stats"]["intervals_seconds"]
        pkt_nums = primary_c2["packet_numbers"]
        fig, ax = plt.subplots(figsize=(11, 4.8), dpi=150)
        fig.patch.set_facecolor(BG_COLOR)
        ax.set_facecolor(PANEL_COLOR)
        ax.plot(range(1, len(deltas) + 1), deltas, marker="o", color=CYAN, linewidth=2)
        mean_val = primary_c2["interval_stats"]["mean_interval_seconds"]
        ax.axhline(mean_val, color=AMBER, linestyle="--", label=f"Mean Interval = {mean_val:.3f}s")
        ax.set_title(
            f"PHASE 1.4 — C2 HTTP BEACON INTERVALS ({primary_c2['internal_host']} -> {primary_c2['c2_ip']}:{primary_c2['c2_port']})",
            color=CYAN,
            fontsize=11.5,
            fontweight="bold",
            pad=10,
        )
        ax.set_xlabel("Beacon Interval Index", color=TEXT_COLOR)
        ax.set_ylabel("Delta (seconds)", color=TEXT_COLOR)
        ax.set_ylim(18.0, 22.0)
        ax.tick_params(colors=TEXT_COLOR)
        ax.legend(facecolor=PANEL_COLOR, edgecolor=AMBER, labelcolor=TEXT_COLOR)
        for spine in ax.spines.values():
            spine.set_edgecolor("#3A506B")
        out_c2 = target_dir / "phase1_c2_beacon.png"
        plt.tight_layout()
        fig.savefig(out_c2, facecolor=BG_COLOR)
        plt.close(fig)
        generated.append(out_c2)

    # 6. Base64 Decoding
    if primary_c2 and primary_c2["decoded_indicators"]:
        ind = primary_c2["decoded_indicators"][0]
        lines = [
            f"Source Host     : {primary_c2['internal_host']}",
            f"Destination C2  : {primary_c2['c2_ip']}:{primary_c2['c2_port']}",
            f"Sample Packet   : #{ind['packet_number']}",
            f"Request Line    : {primary_c2['request_lines'][0] if primary_c2['request_lines'] else 'N/A'}",
            f"Host Header     : {primary_c2['http_headers'].get('Host', 'N/A')} (Decoy Host header)",
            f"Suspicious Hdr  : {ind['header']}: {ind['encoded_value']}",
            "-" * 78,
            f"Base64 Encoded  : {ind['encoded_value']}",
            f"Decoded C2      : {ind['decoded_value']}",
            "Technique       : HTTP header steganography / Base64 obfuscation",
        ]
        generated.append(
            _render_terminal_card(
                "PHASE 1.4 — BASE64 C2 DOMAIN DECODING",
                "Hidden C2 domain extracted from HTTP X-Update header",
                lines,
                target_dir / "phase1_base64_decoding.png",
                accent=CYAN,
            )
        )

    return generated
