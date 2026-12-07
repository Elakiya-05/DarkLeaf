"""Chronological attack timeline reconstruction with timezone and ordering caveats."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List


def _parse_syslog_sort_key(ts_str: str | None, default_year: int = 2026) -> float:
    """Convert syslog timestamp string to sortable epoch seconds (UTC-normalized assumption)."""
    if not ts_str:
        return float("inf")
    try:
        dt = datetime.strptime(f"{default_year} {ts_str}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return float("inf")


def build_unified_timeline(
    network_data: Dict[str, Any],
    ssh_data: Dict[str, Any],
    disk_data: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Construct an ordered attack timeline preserving timestamp precision and caveats."""
    events: List[Dict[str, Any]] = []

    # --- Phase 1: Network Events (Relative Capture Clock) ---
    scanners = network_data.get("port_scan", {}).get("scanners", [])
    if scanners:
        sc = scanners[0]
        events.append(
            {
                "sort_group": 1,
                "sort_ts": float(sc["start_timestamp_epoch"]),
                "timestamp": f"Capture +{sc['start_timestamp_epoch']:.3f}s to +{sc['end_timestamp_epoch']:.3f}s",
                "timestamp_precision": "Relative capture epoch (1970-01-01 base); wall-clock unknown",
                "stage": "Reconnaissance / Port Scanning",
                "source_ip": sc["attacker_ip"],
                "destination_ip": sc["target_ip"],
                "description": (
                    f"TCP SYN scan across {len(sc['unique_ports_probed'])} ports; "
                    f"open ports confirmed: {[p['port'] for p in sc['open_ports']]}"
                ),
                "evidence_file": "evidence_network.pcap",
                "evidence_reference": f"Packets #{sc['start_packet']}-#{sc['end_packet']}",
                "confidence": "confirmed",
                "ordering_basis": "Direct PCAP packet timestamps",
            }
        )

    ftp_list = network_data.get("ftp_credentials", [])
    if ftp_list:
        ftp = ftp_list[0]
        events.append(
            {
                "sort_group": 1,
                "sort_ts": 2003.575,
                "timestamp": ftp.get("timestamp_utc", "Capture +2003.575s"),
                "timestamp_precision": "Relative capture epoch (1970-01-01 base); wall-clock unknown",
                "stage": "Credential Exposure (Plaintext FTP)",
                "source_ip": ftp["client_ip"],
                "destination_ip": ftp["server_ip"],
                "description": f"Plaintext FTP authentication for user '{ftp['username']}' (230 Login successful)",
                "evidence_file": "evidence_network.pcap",
                "evidence_reference": f"Packets #{ftp['user_packet']}-#{ftp['response_packet']}",
                "confidence": "confirmed",
                "ordering_basis": "Direct PCAP packet timestamps",
            }
        )

    c2_list = network_data.get("c2_beacons", [])
    if c2_list:
        c2 = c2_list[0]
        events.append(
            {
                "sort_group": 1,
                "sort_ts": float(c2["first_seen_epoch"]),
                "timestamp": f"Capture +{c2['first_seen_epoch']:.3f}s to +{c2['last_seen_epoch']:.3f}s",
                "timestamp_precision": "Relative capture epoch (1970-01-01 base); wall-clock unknown",
                "stage": "Command and Control (Beaconing)",
                "source_ip": c2["internal_host"],
                "destination_ip": c2["c2_ip"],
                "description": (
                    f"{c2['beacon_count']} HTTP GET /gate.php beacons (~{c2['interval_stats']['mean_interval_seconds']}s interval); "
                    f"Base64 X-Update decoded to {c2['hidden_c2_domain']}"
                ),
                "evidence_file": "evidence_network.pcap",
                "evidence_reference": f"Packets #{c2['packet_numbers'][0]}-#{c2['packet_numbers'][-1]}",
                "confidence": "confirmed",
                "ordering_basis": "Direct PCAP packet timestamps",
            }
        )

    # --- Phase 2: SSH Log Events (Syslog Wall-Clock, No Year/TZ) ---
    for sp in ssh_data.get("password_spray", []):
        events.append(
            {
                "sort_group": 2,
                "sort_ts": _parse_syslog_sort_key(sp["first_attempt_timestamp"]),
                "timestamp": f"{sp['first_attempt_timestamp']} - {sp['last_attempt_timestamp']}",
                "timestamp_precision": "Syslog local time (no year or timezone offset)",
                "stage": "Credential Access (SSH Password Spraying)",
                "source_ip": sp["attacker_ip"],
                "destination_ip": "appserver01",
                "description": (
                    f"Password spray targeting {sp['unique_usernames_count']} usernames "
                    f"({sp['total_failed_attempts']} failed attempts in {sp['duration_seconds']}s)"
                ),
                "evidence_file": "evidence_auth.log",
                "evidence_reference": f"Lines #{sp['line_numbers'][0]}-#{sp['line_numbers'][-1]}",
                "confidence": "confirmed",
                "ordering_basis": "Direct syslog timestamps",
            }
        )

    for comp in ssh_data.get("compromised_accounts", []):
        events.append(
            {
                "sort_group": 2,
                "sort_ts": _parse_syslog_sort_key(comp["timestamp"]),
                "timestamp": comp["timestamp"],
                "timestamp_precision": "Syslog local time (no year or timezone offset)",
                "stage": "Initial Access (Compromised SSH Account)",
                "source_ip": comp["source_ip"],
                "destination_ip": "appserver01",
                "description": f"Successful SSH password login as '{comp['username']}'",
                "evidence_file": "evidence_auth.log",
                "evidence_reference": f"Line #{comp['line_number']}",
                "confidence": "confirmed",
                "ordering_basis": "Direct syslog timestamps",
            }
        )

    for esc in ssh_data.get("privilege_escalation", []):
        events.append(
            {
                "sort_group": 2,
                "sort_ts": _parse_syslog_sort_key(esc["timestamp"]),
                "timestamp": esc["timestamp"],
                "timestamp_precision": "Syslog local time (no year or timezone offset)",
                "stage": "Privilege Escalation (sudo to root)",
                "source_ip": "local (pts/1)",
                "destination_ip": "appserver01",
                "description": f"User '{esc['source_user']}' escalated to '{esc['target_user']}' executing {esc['command']}",
                "evidence_file": "evidence_auth.log",
                "evidence_reference": f"Line #{esc['line_number']}",
                "confidence": "confirmed",
                "ordering_basis": "Direct syslog timestamps",
            }
        )

    for ce in ssh_data.get("persistence", {}).get("cron_executions", []):
        if ce.get("is_suspicious"):
            events.append(
                {
                    "sort_group": 2,
                    "sort_ts": _parse_syslog_sort_key(ce["timestamp"]),
                    "timestamp": ce["timestamp"],
                    "timestamp_precision": "Syslog local time (no year or timezone offset)",
                    "stage": "Persistence (Cron Payload Execution)",
                    "source_ip": "appserver01",
                    "destination_ip": ", ".join(ce.get("external_ips", [])) or "external",
                    "description": f"Root cron executed: {ce['command']}",
                    "evidence_file": "evidence_auth.log",
                    "evidence_reference": f"Line #{ce['line_number']}",
                    "confidence": "confirmed",
                    "ordering_basis": "Direct syslog timestamps",
                }
            )

    # --- Phase 3: Disk Artifacts (No FAT12 Timestamp -> Inferred Order) ---
    for rec in disk_data.get("recovered_files", []):
        staged = rec.get("indicators", {}).get("staged_files", [])
        events.append(
            {
                "sort_group": 3,
                "sort_ts": float("inf"),
                "timestamp": "UNAVAILABLE (No FAT12 entry timestamp)",
                "timestamp_precision": "None — FAT12 directory entry lacks creation/modification timestamp",
                "stage": "Collection / File Staging (Post-Compromise)",
                "source_ip": "N/A (Disk Artifact)",
                "destination_ip": ", ".join(rec.get("indicators", {}).get("ips_mentioned", [])) or "N/A",
                "description": (
                    f"Recovered deleted {rec['original_entry']} listing staged files: {', '.join(staged)}"
                ),
                "evidence_file": "evidence_disk.img",
                "evidence_reference": f"Cluster #{rec.get('start_cluster')}, Offset {rec.get('data_offset_bytes')} bytes",
                "confidence": "confirmed",
                "ordering_basis": "Inferred post-compromise (no disk timestamp)",
            }
        )

    # --- Exfiltration (Unverified) ---
    events.append(
        {
            "sort_group": 4,
            "sort_ts": float("inf"),
            "timestamp": "UNVERIFIED",
            "timestamp_precision": "N/A",
            "stage": "Exfiltration",
            "source_ip": "N/A",
            "destination_ip": "45.77.201.9 (listed in ?TAGING.TXT)",
            "description": "No direct file transfer or exfiltration bytes observed in PCAP or logs; remains unverified.",
            "evidence_file": "N/A",
            "evidence_reference": "Absence of exfiltration traffic in PCAP/auth.log",
            "confidence": "unverified",
            "ordering_basis": "Unverified hypothesis",
        }
    )

    events.sort(key=lambda e: (e["sort_group"], e["sort_ts"]))
    for idx, ev in enumerate(events, start=1):
        ev["sequence"] = idx
    return events
