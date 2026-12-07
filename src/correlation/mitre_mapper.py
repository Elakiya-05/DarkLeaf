"""Evidence-backed MITRE ATT&CK mapping for Operation DarkLeaf."""

from __future__ import annotations

from typing import Any, Dict, List


def build_mitre_mapping(
    network_data: Dict[str, Any],
    ssh_data: Dict[str, Any],
    disk_data: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Map verified forensic findings to MITRE ATT&CK tactics and techniques."""
    mappings: List[Dict[str, Any]] = []

    scanners = network_data.get("port_scan", {}).get("scanners", [])
    if scanners:
        sc = scanners[0]
        mappings.append(
            {
                "tactic": "Discovery",
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery",
                "evidence_reference": f"evidence_network.pcap Packets #{sc['start_packet']}-#{sc['end_packet']} ({sc['attacker_ip']} -> {sc['target_ip']})",
                "reasoning": "TCP SYN scan probed 12 ports to enumerate open services (21, 22, 445).",
                "confidence": "confirmed",
                "caveat": "Source IP is internal (10.10.0.50); scan origin relative to external attacker is inferred.",
            }
        )

    sprays = ssh_data.get("password_spray", [])
    if sprays:
        sp = sprays[0]
        mappings.append(
            {
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "technique_name": "Brute Force (Password Spraying)",
                "evidence_reference": f"evidence_auth.log Lines #{sp['line_numbers'][0]}-#{sp['line_numbers'][-1]} (from {sp['attacker_ip']})",
                "reasoning": f"Single external IP tested {sp['unique_usernames_count']} distinct usernames with 1 attempt each over {sp['duration_seconds']}s.",
                "confidence": "confirmed",
                "caveat": "Passwords tested are not logged in auth.log.",
            }
        )

    comp = ssh_data.get("compromised_accounts", [])
    if comp:
        c = comp[0]
        mappings.append(
            {
                "tactic": "Initial Access",
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "evidence_reference": f"evidence_auth.log Line #{c['line_number']} (Accepted password for {c['username']} from {c['source_ip']})",
                "reasoning": f"Attacker authenticated as '{c['username']}' immediately following password spray.",
                "confidence": "confirmed",
                "caveat": "Matches FTP username in PCAP Packet #29, but password reuse is probable rather than directly logged.",
            }
        )

    esc = ssh_data.get("privilege_escalation", [])
    if esc:
        mappings.append(
            {
                "tactic": "Privilege Escalation",
                "technique_id": "T1548",
                "technique_name": "Abuse Elevation Control Mechanism (Sudo)",
                "evidence_reference": f"evidence_auth.log Lines #{esc[0]['line_number']}-#{esc[-1]['line_number']}",
                "reasoning": f"Compromised account '{esc[0]['source_user']}' used sudo to spawn /bin/bash as root and edit root crontab.",
                "confidence": "confirmed",
                "caveat": "Requires pre-existing sudoers permission for backup_svc.",
            }
        )

    pers = ssh_data.get("persistence", {})
    if pers.get("persistence_detected"):
        ce = pers.get("cron_executions", [{}])[0]
        mappings.append(
            {
                "tactic": "Persistence",
                "technique_id": "T1053",
                "technique_name": "Scheduled Task/Job (Cron)",
                "evidence_reference": f"evidence_auth.log Line #{ce.get('line_number', '?')} (CRON[4252])",
                "reasoning": f"Root cron job executed remote payload retrieval: {ce.get('command', '')}",
                "confidence": "confirmed",
                "caveat": "Observed single cron execution in log window; recurring schedule inferred from crontab.",
            }
        )

    c2 = network_data.get("c2_beacons", [])
    if c2:
        b = c2[0]
        mappings.append(
            {
                "tactic": "Command and Control",
                "technique_id": "T1071",
                "technique_name": "Application Layer Protocol (HTTP)",
                "evidence_reference": f"evidence_network.pcap Packets #{b['packet_numbers'][0]}-#{b['packet_numbers'][-1]} ({b['internal_host']} -> {b['c2_ip']})",
                "reasoning": f"15 periodic HTTP GET /gate.php beacons (~{b['interval_stats']['mean_interval_seconds']}s) with Base64-encoded C2 domain ({b['hidden_c2_domain']}) in X-Update header.",
                "confidence": "confirmed",
                "caveat": "Decoy Host header (cdn-mirror.example) used to blend traffic.",
            }
        )

    disk_ind = disk_data.get("summary_indicators", {})
    if disk_ind.get("staged_files"):
        mappings.append(
            {
                "tactic": "Collection",
                "technique_id": "T1074",
                "technique_name": "Data Staged",
                "evidence_reference": "evidence_disk.img deleted ?TAGING.TXT (cluster #4, offset 19968 bytes)",
                "reasoning": f"Recovered staging list enumerates target files: {', '.join(disk_ind['staged_files'])}.",
                "confidence": "strongly_supported",
                "caveat": "Staging list is recovered, but the staged archives themselves are not present on the 4MB FAT12 image.",
            }
        )

    return mappings
