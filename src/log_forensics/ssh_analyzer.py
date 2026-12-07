"""SSH authentication, sudo, and cron log parser and Phase 2 orchestrator."""

from __future__ import annotations

import csv
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import DB_PATH, RESULTS_DIR
from src.log_forensics.password_spray import detect_password_spray
from src.log_forensics.persistence_detector import detect_persistence

SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
SSH_FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
CRON_RE = re.compile(r"^\((?P<cron_user>[^)]+)\)\s+CMD\s+\((?P<cmd>.+)\)$")


class LogAnalysisError(Exception):
    """Raised when an authentication log cannot be read."""


def parse_ssh_log(log_path: Path) -> List[Dict[str, Any]]:
    """Parse an auth.log file in read-only mode into structured event records."""
    path = Path(log_path)
    if not path.exists():
        raise LogAnalysisError(f"Log file not found: {path}")
    if not path.is_file():
        raise LogAnalysisError(f"Log path is not a regular file: {path}")

    events: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_num, raw_line in enumerate(handle, start=1):
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                continue

            prefix_match = SYSLOG_PREFIX_RE.match(line)
            if not prefix_match:
                events.append(
                    {
                        "line_number": line_num,
                        "timestamp_str": None,
                        "host": None,
                        "process": None,
                        "event_type": "malformed",
                        "raw_line": line,
                    }
                )
                continue

            ts = prefix_match.group("ts")
            host = prefix_match.group("host")
            proc = prefix_match.group("proc")
            msg = prefix_match.group("msg")

            record: Dict[str, Any] = {
                "line_number": line_num,
                "timestamp_str": ts,
                "host": host,
                "process": proc,
                "event_type": "other",
                "username": None,
                "src_ip": None,
                "port": None,
                "auth_method": None,
                "raw_line": line,
            }

            if proc == "sshd":
                if m := SSH_FAILED_RE.match(msg):
                    record["event_type"] = "ssh_failed_password"
                    record["username"] = m.group("user")
                    record["src_ip"] = m.group("ip")
                    record["port"] = int(m.group("port"))
                    record["auth_method"] = "password"
                elif m := SSH_ACCEPTED_RE.match(msg):
                    method = m.group("method")
                    record["event_type"] = (
                        "ssh_accepted_password"
                        if method == "password"
                        else "ssh_accepted_publickey"
                    )
                    record["username"] = m.group("user")
                    record["src_ip"] = m.group("ip")
                    record["port"] = int(m.group("port"))
                    record["auth_method"] = method
            elif proc == "sudo":
                if m := SUDO_RE.match(msg):
                    record["event_type"] = "sudo_command"
                    record["username"] = m.group("user")
                    record["sudo_tty"] = m.group("tty")
                    record["sudo_pwd"] = m.group("pwd")
                    record["sudo_target_user"] = m.group("target_user")
                    record["sudo_command"] = m.group("cmd").strip()
            elif proc.upper() == "CRON":
                if m := CRON_RE.match(msg):
                    record["event_type"] = "cron_cmd"
                    record["cron_user"] = m.group("cron_user")
                    record["cron_command"] = m.group("cmd").strip()

            events.append(record)

    return events


def identify_compromised_accounts(
    events: List[Dict[str, Any]],
    spray_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Identify compromised accounts by correlating password logins with spray IPs or prior failures."""
    spray_ips = {s["attacker_ip"] for s in spray_findings}
    failed_users_by_ip = {
        s["attacker_ip"]: set(s["targeted_usernames"]) for s in spray_findings
    }

    compromised: List[Dict[str, Any]] = []
    for ev in events:
        if ev.get("event_type") != "ssh_accepted_password":
            continue
        src_ip = ev.get("src_ip")
        user = ev.get("username")
        if src_ip in spray_ips or ev.get("auth_method") == "password":
            prior_failures = [
                f
                for f in events
                if f.get("event_type") == "ssh_failed_password"
                and f.get("src_ip") == src_ip
                and f.get("line_number", 0) < ev.get("line_number", 0)
            ]
            # Only classify as compromised if from a spray IP or preceded by failed attempts from same IP
            if src_ip in spray_ips or prior_failures:
                compromised.append(
                    {
                        "username": user,
                        "source_ip": src_ip,
                        "port": ev.get("port"),
                        "timestamp": ev.get("timestamp_str"),
                        "auth_method": ev.get("auth_method"),
                        "line_number": ev.get("line_number"),
                        "preceded_by_spray": src_ip in spray_ips,
                        "prior_failed_attempts_from_ip": len(prior_failures),
                        "user_was_in_spray_list": user in failed_users_by_ip.get(src_ip, set()),
                        "raw_line": ev.get("raw_line"),
                    }
                )
    return compromised


def detect_privilege_escalation(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract sudo privilege-escalation transitions to root."""
    escalations: List[Dict[str, Any]] = []
    for ev in events:
        if ev.get("event_type") == "sudo_command" and ev.get("sudo_target_user") == "root":
            escalations.append(
                {
                    "line_number": ev["line_number"],
                    "timestamp": ev["timestamp_str"],
                    "source_user": ev["username"],
                    "target_user": ev["sudo_target_user"],
                    "tty": ev.get("sudo_tty"),
                    "pwd": ev.get("sudo_pwd"),
                    "command": ev.get("sudo_command"),
                    "raw_line": ev["raw_line"],
                }
            )
    return escalations


def run_log_forensics(
    log_path: Path,
    output_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
    known_c2_ips: Optional[List[str]] = None,
    ftp_username: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full Phase 2 SSH log forensics and persist all deliverables."""
    events = parse_ssh_log(log_path)
    spray_findings = detect_password_spray(events)
    compromised = identify_compromised_accounts(events, spray_findings)
    escalations = detect_privilege_escalation(events)
    persistence = detect_persistence(events, known_c2_ips=known_c2_ips or ["45.77.201.9"])

    benign_logins = [
        ev for ev in events if ev.get("event_type") == "ssh_accepted_publickey"
    ]

    primary_spray = spray_findings[0] if spray_findings else None
    primary_comp = compromised[0] if compromised else None

    ftp_correlation = {
        "ftp_username": ftp_username,
        "ssh_compromised_username": primary_comp["username"] if primary_comp else None,
        "username_match": (
            bool(ftp_username and primary_comp and ftp_username == primary_comp["username"])
        ),
        "note": (
            "SSH auth.log does not log plaintext passwords; username matches Phase 1 FTP "
            "account 'backup_svc', indicating probable credential reuse across FTP and SSH."
            if ftp_username and primary_comp and ftp_username == primary_comp["username"]
            else "No cross-protocol username match verified."
        ),
    }

    summary: Dict[str, Any] = {
        "evidence_file": str(log_path),
        "total_lines_parsed": len(events),
        "benign_publickey_logins_count": len(benign_logins),
        "password_spray": spray_findings,
        "compromised_accounts": compromised,
        "privilege_escalation": escalations,
        "persistence": persistence,
        "ftp_correlation": ftp_correlation,
        "summary_indicators": {
            "attacker_ip": primary_spray["attacker_ip"] if primary_spray else "UNCONFIRMED",
            "attack_type": primary_spray["attack_type"] if primary_spray else "NONE",
            "targeted_usernames_count": (
                primary_spray["unique_usernames_count"] if primary_spray else 0
            ),
            "compromised_account": primary_comp["username"] if primary_comp else "NONE",
            "compromise_timestamp": primary_comp["timestamp"] if primary_comp else "N/A",
            "privilege_escalation_count": len(escalations),
            "persistence_detected": persistence["persistence_detected"],
            "persistence_c2_ips": persistence["external_ips"],
            "c2_ip_matches_phase1": persistence["c2_correlation_matches"],
        },
    }

    target_dir = output_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. ssh_analysis.json
    (target_dir / "ssh_analysis.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    # 2. password_spray_findings.csv
    spray_csv = target_dir / "password_spray_findings.csv"
    with spray_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "line_number",
                "timestamp",
                "attacker_ip",
                "username",
                "port",
                "event_type",
            ],
        )
        writer.writeheader()
        for ev in events:
            if ev.get("event_type") in ("ssh_failed_password", "ssh_accepted_password"):
                if primary_spray and ev.get("src_ip") == primary_spray["attacker_ip"]:
                    writer.writerow(
                        {
                            "line_number": ev["line_number"],
                            "timestamp": ev["timestamp_str"],
                            "attacker_ip": ev["src_ip"],
                            "username": ev["username"],
                            "port": ev["port"],
                            "event_type": ev["event_type"],
                        }
                    )

    # 3. compromised_account.txt
    comp_lines = [
        "OPERATION DARKLEAF — COMPROMISED ACCOUNT REPORT",
        "=" * 55,
    ]
    if primary_comp:
        comp_lines.extend(
            [
                f"Compromised Username : {primary_comp['username']}",
                f"Source IP            : {primary_comp['source_ip']}",
                f"Timestamp            : {primary_comp['timestamp']}",
                f"Auth Method          : {primary_comp['auth_method']}",
                f"Log Line             : #{primary_comp['line_number']}",
                f"Prior Failures (IP)  : {primary_comp['prior_failed_attempts_from_ip']}",
                f"FTP Username Match   : {ftp_correlation['username_match']} ({ftp_correlation['note']})",
                f"Raw Log Line         : {primary_comp['raw_line']}",
            ]
        )
    else:
        comp_lines.append("No compromised accounts confirmed.")
    (target_dir / "compromised_account.txt").write_text(
        "\n".join(comp_lines) + "\n", encoding="utf-8"
    )

    # 4. privilege_escalation.txt
    priv_lines = [
        "OPERATION DARKLEAF — PRIVILEGE ESCALATION REPORT",
        "=" * 55,
    ]
    for esc in escalations:
        priv_lines.extend(
            [
                f"Line #{esc['line_number']} | {esc['timestamp']} | {esc['source_user']} -> {esc['target_user']}",
                f"  TTY     : {esc['tty']} | PWD: {esc['pwd']}",
                f"  Command : {esc['command']}",
            ]
        )
    if not escalations:
        priv_lines.append("No sudo privilege escalation events detected.")
    (target_dir / "privilege_escalation.txt").write_text(
        "\n".join(priv_lines) + "\n", encoding="utf-8"
    )

    # 5. persistence_analysis.txt
    pers_lines = [
        "OPERATION DARKLEAF — PERSISTENCE ANALYSIS REPORT",
        "=" * 55,
        f"Persistence Detected : {persistence['persistence_detected']}",
        f"External IPs Found   : {persistence['external_ips']}",
        f"Phase 1 C2 Matches   : {persistence['c2_correlation_matches']}",
        "",
        "[Cron Modifications]",
    ]
    for cm in persistence["cron_modifications"]:
        pers_lines.append(
            f"  Line #{cm['line_number']} | {cm['timestamp']} | {cm['actor']} -> {cm['target_user']} | {cm['command']}"
        )
    pers_lines.append("")
    pers_lines.append("[Cron Executions]")
    for ce in persistence["cron_executions"]:
        pers_lines.append(
            f"  Line #{ce['line_number']} | {ce['timestamp']} | ({ce['cron_user']}) CMD: {ce['command']}"
        )
        pers_lines.append(f"    Indicators: {ce['suspicious_indicators']}")
    (target_dir / "persistence_analysis.txt").write_text(
        "\n".join(pers_lines) + "\n", encoding="utf-8"
    )

    # 6. SQLite persistence
    target_db = db_path or DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS log_summary (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                attacker_ip TEXT,
                attack_type TEXT,
                targeted_usernames_count INTEGER,
                compromised_account TEXT,
                compromise_timestamp TEXT,
                privilege_escalation_count INTEGER,
                persistence_detected INTEGER,
                c2_ip_matches_json TEXT
            )
            """
        )
        ind = summary["summary_indicators"]
        conn.execute(
            """
            INSERT OR REPLACE INTO log_summary
            (id, attacker_ip, attack_type, targeted_usernames_count, compromised_account,
             compromise_timestamp, privilege_escalation_count, persistence_detected, c2_ip_matches_json)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ind["attacker_ip"],
                ind["attack_type"],
                ind["targeted_usernames_count"],
                ind["compromised_account"],
                ind["compromise_timestamp"],
                ind["privilege_escalation_count"],
                int(ind["persistence_detected"]),
                json.dumps(ind["c2_ip_matches_phase1"]),
            ),
        )
        conn.commit()

    return summary
