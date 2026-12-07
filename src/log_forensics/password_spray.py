"""Password spraying detection and classification for SSH authentication logs."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List


def _parse_syslog_ts(ts_str: str, default_year: int = 2026) -> float | None:
    """Convert syslog timestamp like 'Dec 01 02:41:01' to epoch seconds."""
    try:
        dt = datetime.strptime(f"{default_year} {ts_str}", "%Y %b %d %H:%M:%S")
        return dt.timestamp()
    except ValueError:
        return None


def detect_password_spray(
    events: List[Dict[str, Any]],
    min_unique_users: int = 3,
) -> List[Dict[str, Any]]:
    """Detect password-spraying activity from parsed SSH events.

    Password spraying is characterized by a single source IP targeting multiple
    distinct usernames with few attempts per username, distinguishing it from
    conventional brute force (many attempts against one or very few usernames).
    """
    failures_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    successes_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for ev in events:
        etype = ev.get("event_type")
        src_ip = ev.get("src_ip")
        if not src_ip:
            continue
        if etype == "ssh_failed_password":
            failures_by_ip[src_ip].append(ev)
        elif etype in ("ssh_accepted_password", "ssh_accepted_publickey"):
            successes_by_ip[src_ip].append(ev)

    findings: List[Dict[str, Any]] = []
    for src_ip, fail_events in failures_by_ip.items():
        ordered = sorted(fail_events, key=lambda e: e["line_number"])
        targeted_users: List[str] = []
        seen_users: set[str] = set()
        attempts_per_user: Dict[str, int] = defaultdict(int)

        for ev in ordered:
            user = ev.get("username") or "unknown"
            attempts_per_user[user] += 1
            if user not in seen_users:
                seen_users.add(user)
                targeted_users.append(user)

        if len(targeted_users) < min_unique_users:
            continue

        avg_attempts_per_user = len(ordered) / len(targeted_users)
        attack_classification = (
            "Password Spraying"
            if avg_attempts_per_user <= 2.0 and len(targeted_users) >= min_unique_users
            else "Hybrid / Credential Stuffing"
        )

        first_ts = ordered[0]["timestamp_str"]
        last_ts = ordered[-1]["timestamp_str"]
        t0 = _parse_syslog_ts(first_ts)
        t1 = _parse_syslog_ts(last_ts)
        duration_sec = round(t1 - t0, 2) if (t0 is not None and t1 is not None) else None

        matching_successes = [
            {
                "line_number": s["line_number"],
                "timestamp": s["timestamp_str"],
                "username": s["username"],
                "auth_method": s.get("auth_method"),
            }
            for s in successes_by_ip.get(src_ip, [])
        ]

        findings.append(
            {
                "attacker_ip": src_ip,
                "attack_type": attack_classification,
                "total_failed_attempts": len(ordered),
                "unique_usernames_count": len(targeted_users),
                "targeted_usernames": targeted_users,
                "attempts_per_user": dict(attempts_per_user),
                "first_attempt_timestamp": first_ts,
                "last_attempt_timestamp": last_ts,
                "duration_seconds": duration_sec,
                "line_numbers": [e["line_number"] for e in ordered],
                "subsequent_successes": matching_successes,
                "rationale": (
                    f"{len(ordered)} failed attempts distributed across {len(targeted_users)} "
                    f"unique usernames (avg {avg_attempts_per_user:.2f} attempts/user) from {src_ip} "
                    f"within {duration_sec}s — characteristic of password spraying rather than "
                    "single-target brute force."
                ),
            }
        )

    return findings
