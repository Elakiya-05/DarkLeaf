"""PCAP packet parser, FTP credential extractor, and network forensics orchestrator."""

from __future__ import annotations

import csv
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from scapy.all import IP, Raw, TCP, rdpcap
from scapy.error import Scapy_Exception

from config.settings import DB_PATH, RESULTS_DIR
from src.network_forensics.c2_detector import detect_c2_beacons
from src.network_forensics.port_scanner_detector import detect_port_scans


class PcapAnalysisError(Exception):
    """Raised when a PCAP file cannot be loaded or parsed."""


def _epoch_to_utc(epoch: float) -> str:
    """Convert Unix epoch seconds to ISO-8601 UTC string."""
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def load_pcap(pcap_path: Path) -> List[Dict[str, Any]]:
    """Load a PCAP file in read-only mode and normalize TCP/IP packet metadata."""
    path = Path(pcap_path)
    if not path.exists():
        raise PcapAnalysisError(f"PCAP file not found: {path}")
    if not path.is_file():
        raise PcapAnalysisError(f"PCAP path is not a regular file: {path}")
    if path.stat().st_size == 0:
        return []

    try:
        raw_packets = rdpcap(str(path))
    except (Scapy_Exception, OSError, EOFError, ValueError) as exc:
        raise PcapAnalysisError(f"Failed to parse PCAP file '{path.name}': {exc}") from exc

    records: List[Dict[str, Any]] = []
    for idx, pkt in enumerate(raw_packets, start=1):
        ts = float(pkt.time)
        record: Dict[str, Any] = {
            "packet_number": idx,
            "timestamp_epoch": ts,
            "timestamp_utc": _epoch_to_utc(ts),
            "protocol": "OTHER",
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "tcp_flags": "",
            "payload_text": "",
            "length": len(pkt),
        }
        if IP in pkt:
            record["src_ip"] = pkt[IP].src
            record["dst_ip"] = pkt[IP].dst
            if TCP in pkt:
                record["protocol"] = "TCP"
                record["src_port"] = int(pkt[TCP].sport)
                record["dst_port"] = int(pkt[TCP].dport)
                record["tcp_flags"] = str(pkt[TCP].flags)
        if Raw in pkt:
            raw_bytes = bytes(pkt[Raw].load)
            record["payload_text"] = raw_bytes.decode("utf-8", errors="replace")
        records.append(record)

    return records


def extract_ftp_credentials(packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract plaintext FTP USER/PASS commands and login responses from TCP/21 traffic."""
    sessions: Dict[tuple[str, int, str, int], Dict[str, Any]] = {}

    for pkt in packets:
        if pkt.get("protocol") != "TCP":
            continue
        sport = pkt.get("src_port")
        dport = pkt.get("dst_port")
        payload = pkt.get("payload_text", "").strip()
        if not payload:
            continue

        if dport == 21:
            sess_key = (pkt["src_ip"], sport, pkt["dst_ip"], dport)
            sess = sessions.setdefault(
                sess_key,
                {
                    "client_ip": pkt["src_ip"],
                    "client_port": sport,
                    "server_ip": pkt["dst_ip"],
                    "server_port": dport,
                    "username": None,
                    "password": None,
                    "user_packet": None,
                    "pass_packet": None,
                    "login_success": False,
                    "response_packet": None,
                    "timestamp_utc": pkt["timestamp_utc"],
                },
            )
            for line in payload.splitlines():
                upper = line.upper()
                if upper.startswith("USER "):
                    sess["username"] = line[5:].strip()
                    sess["user_packet"] = pkt["packet_number"]
                elif upper.startswith("PASS "):
                    sess["password"] = line[5:].strip()
                    sess["pass_packet"] = pkt["packet_number"]
        elif sport == 21:
            sess_key = (pkt["dst_ip"], dport, pkt["src_ip"], sport)
            sess = sessions.get(sess_key)
            if sess and payload.startswith("230"):
                sess["login_success"] = True
                sess["response_packet"] = pkt["packet_number"]

    return [
        s for s in sessions.values() if s["username"] is not None or s["password"] is not None
    ]


def _sanitize_ftp_findings(
    ftp_findings: List[Dict[str, Any]], redact: bool
) -> List[Dict[str, Any]]:
    """Return FTP findings with optional password redaction for public outputs."""
    if not redact:
        return ftp_findings
    sanitized = []
    for item in ftp_findings:
        copy = dict(item)
        if copy.get("password"):
            copy["password"] = "[REDACTED]"
        sanitized.append(copy)
    return sanitized


def run_network_forensics(
    pcap_path: Path,
    output_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
    redact_credentials: bool = False,
) -> Dict[str, Any]:
    """Run full Phase 1 network forensics and write JSON, TXT, CSV, and SQLite outputs."""
    packets = load_pcap(pcap_path)
    port_scan_results = detect_port_scans(packets)
    ftp_findings = extract_ftp_credentials(packets)
    c2_beacons = detect_c2_beacons(packets)

    primary_scan = port_scan_results["scanners"][0] if port_scan_results["scanners"] else None
    primary_ftp = ftp_findings[0] if ftp_findings else None
    primary_c2 = c2_beacons[0] if c2_beacons else None

    summary: Dict[str, Any] = {
        "evidence_file": str(pcap_path),
        "total_packets": len(packets),
        "attacker_ip": primary_scan["attacker_ip"] if primary_scan else None,
        "target_server": primary_scan["target_ip"] if primary_scan else None,
        "port_scan": port_scan_results,
        "ftp_credentials": _sanitize_ftp_findings(ftp_findings, redact_credentials),
        "c2_beacons": c2_beacons,
        "summary_indicators": {
            "attacker_ip": primary_scan["attacker_ip"] if primary_scan else "UNCONFIRMED",
            "target_server": primary_scan["target_ip"] if primary_scan else "UNCONFIRMED",
            "open_ports": [p["port"] for p in primary_scan["open_ports"]] if primary_scan else [],
            "ftp_client_ip": primary_ftp["client_ip"] if primary_ftp else "UNAVAILABLE",
            "ftp_username": primary_ftp["username"] if primary_ftp else "UNAVAILABLE",
            "ftp_password": (
                "[REDACTED]"
                if redact_credentials and primary_ftp
                else (primary_ftp["password"] if primary_ftp else "UNAVAILABLE")
            ),
            "c2_internal_host": primary_c2["internal_host"] if primary_c2 else "UNCONFIRMED",
            "c2_ip": primary_c2["c2_ip"] if primary_c2 else "UNCONFIRMED",
            "c2_beacon_interval_sec": (
                primary_c2["interval_stats"]["mean_interval_seconds"] if primary_c2 else None
            ),
            "c2_hidden_domain": primary_c2["hidden_c2_domain"] if primary_c2 else "UNCONFIRMED",
        },
    }

    target_dir = output_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. JSON output
    json_path = target_dir / "network_analysis.json"
    with json_path.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    # 2. Text report
    txt_path = target_dir / "network_analysis.txt"
    lines = [
        "OPERATION DARKLEAF — PHASE 1 NETWORK FORENSICS REPORT",
        "=" * 60,
        f"Evidence File : {pcap_path}",
        f"Total Packets : {len(packets)}",
        "",
        "[1] PORT SCAN & ATTACKER IDENTIFICATION",
        f"  Attacker IP   : {summary['summary_indicators']['attacker_ip']}",
        f"  Target Server : {summary['summary_indicators']['target_server']}",
        f"  Open Ports    : {summary['summary_indicators']['open_ports']}",
    ]
    if primary_scan:
        for op in primary_scan["open_ports"]:
            lines.append(
                f"    - Port {op['port']}/{op['service']} (SYN pkt #{op['syn_packet']}, SYN-ACK pkt #{op['syn_ack_packet']})"
            )
    lines.extend(
        [
            "",
            "[2] FTP CREDENTIAL EXTRACTION",
            f"  Client IP     : {summary['summary_indicators']['ftp_client_ip']}",
            f"  Username      : {summary['summary_indicators']['ftp_username']}",
            f"  Password      : {summary['summary_indicators']['ftp_password']}",
        ]
    )
    if primary_ftp:
        lines.append(
            f"  Packets       : USER pkt #{primary_ftp['user_packet']}, PASS pkt #{primary_ftp['pass_packet']}, 230 pkt #{primary_ftp['response_packet']}"
        )
    lines.extend(
        [
            "",
            "[3] C2 BEACON & BASE64 DECODING",
            f"  Internal Host : {summary['summary_indicators']['c2_internal_host']}",
            f"  C2 IP         : {summary['summary_indicators']['c2_ip']}",
            f"  Mean Interval : {summary['summary_indicators']['c2_beacon_interval_sec']} s",
            f"  Hidden Domain : {summary['summary_indicators']['c2_hidden_domain']}",
        ]
    )
    if primary_c2 and primary_c2["decoded_indicators"]:
        ind = primary_c2["decoded_indicators"][0]
        lines.append(
            f"  Header        : {ind['header']}: {ind['encoded_value']} -> {ind['decoded_value']} (pkt #{ind['packet_number']})"
        )
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 3. network_findings.csv
    findings_csv = target_dir / "network_findings.csv"
    findings_rows = []
    if primary_scan:
        findings_rows.append(
            {
                "category": "Port Scan",
                "indicator": primary_scan["attacker_ip"],
                "target": primary_scan["target_ip"],
                "details": f"SYN scan across {len(primary_scan['unique_ports_probed'])} ports; open={summary['summary_indicators']['open_ports']}",
                "packet_range": f"{primary_scan['start_packet']}-{primary_scan['end_packet']}",
                "confidence": "Confirmed",
            }
        )
    if primary_ftp:
        findings_rows.append(
            {
                "category": "FTP Credentials",
                "indicator": primary_ftp["username"],
                "target": f"{primary_ftp['server_ip']}:21",
                "details": f"Plaintext FTP login from {primary_ftp['client_ip']} (login_success={primary_ftp['login_success']})",
                "packet_range": f"{primary_ftp['user_packet']}-{primary_ftp['response_packet']}",
                "confidence": "Confirmed",
            }
        )
    if primary_c2:
        findings_rows.append(
            {
                "category": "C2 Beacon",
                "indicator": primary_c2["c2_ip"],
                "target": primary_c2["internal_host"],
                "details": f"{primary_c2['beacon_count']} HTTP GET beacons; mean interval {primary_c2['interval_stats']['mean_interval_seconds']}s; decoded domain={primary_c2['hidden_c2_domain']}",
                "packet_range": f"{primary_c2['packet_numbers'][0]}-{primary_c2['packet_numbers'][-1]}",
                "confidence": "Confirmed",
            }
        )
    with findings_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["category", "indicator", "target", "details", "packet_range", "confidence"],
        )
        writer.writeheader()
        writer.writerows(findings_rows)

    # 4. network_evidence_references.csv
    refs_csv = target_dir / "network_evidence_references.csv"
    ref_rows = []
    if primary_scan:
        for probe in primary_scan["probes"]:
            ref_rows.append(
                {
                    "finding_type": "Port Scan Probe",
                    "packet_number": probe["syn_packet"],
                    "timestamp_utc": probe["timestamp_utc"],
                    "src_ip": primary_scan["attacker_ip"],
                    "dst_ip": primary_scan["target_ip"],
                    "dst_port": probe["dst_port"],
                    "detail": f"SYN -> {probe['status']} (resp pkt #{probe['response_packet']})",
                }
            )
    if primary_ftp:
        ref_rows.append(
            {
                "finding_type": "FTP USER",
                "packet_number": primary_ftp["user_packet"],
                "timestamp_utc": primary_ftp["timestamp_utc"],
                "src_ip": primary_ftp["client_ip"],
                "dst_ip": primary_ftp["server_ip"],
                "dst_port": 21,
                "detail": f"USER {primary_ftp['username']}",
            }
        )
        ref_rows.append(
            {
                "finding_type": "FTP PASS",
                "packet_number": primary_ftp["pass_packet"],
                "timestamp_utc": primary_ftp["timestamp_utc"],
                "src_ip": primary_ftp["client_ip"],
                "dst_ip": primary_ftp["server_ip"],
                "dst_port": 21,
                "detail": "PASS [REDACTED]" if redact_credentials else f"PASS {primary_ftp['password']}",
            }
        )
    if primary_c2:
        for pkt_num in primary_c2["packet_numbers"]:
            pkt_obj = next((p for p in packets if p["packet_number"] == pkt_num), None)
            ref_rows.append(
                {
                    "finding_type": "C2 HTTP Beacon",
                    "packet_number": pkt_num,
                    "timestamp_utc": pkt_obj["timestamp_utc"] if pkt_obj else "",
                    "src_ip": primary_c2["internal_host"],
                    "dst_ip": primary_c2["c2_ip"],
                    "dst_port": primary_c2["c2_port"],
                    "detail": f"Hidden domain: {primary_c2['hidden_c2_domain']}",
                }
            )
    with refs_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["finding_type", "packet_number", "timestamp_utc", "src_ip", "dst_ip", "dst_port", "detail"],
        )
        writer.writeheader()
        writer.writerows(ref_rows)

    # 5. SQLite persistence
    target_db = db_path or DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS network_summary (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                attacker_ip TEXT,
                target_server TEXT,
                open_ports_json TEXT,
                c2_internal_host TEXT,
                c2_ip TEXT,
                c2_interval_sec REAL,
                c2_hidden_domain TEXT
            )
            """
        )
        ind = summary["summary_indicators"]
        conn.execute(
            """
            INSERT OR REPLACE INTO network_summary
            (id, attacker_ip, target_server, open_ports_json, c2_internal_host, c2_ip, c2_interval_sec, c2_hidden_domain)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ind["attacker_ip"],
                ind["target_server"],
                json.dumps(ind["open_ports"]),
                ind["c2_internal_host"],
                ind["c2_ip"],
                ind["c2_beacon_interval_sec"],
                ind["c2_hidden_domain"],
            ),
        )
        conn.commit()

    return summary
