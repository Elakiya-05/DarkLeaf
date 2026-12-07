"""Sigma YAML validator and Python-based password-spray aggregation evaluator."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import yaml

REQUIRED_SIGMA_FIELDS = ("title", "id", "status", "description", "logsource", "detection", "level")


def validate_sigma_yaml(rule_path: Path) -> Dict[str, Any]:
    """Parse and validate required Sigma rule structure using PyYAML."""
    path = Path(rule_path)
    if not path.exists():
        return {"valid": False, "rule": None, "errors": [f"Rule file not found: {path}"]}

    try:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return {"valid": False, "rule": None, "errors": [f"YAML parse error: {exc}"]}

    if not isinstance(rule, dict):
        return {"valid": False, "rule": None, "errors": ["Sigma rule must be a YAML mapping"]}

    missing = [field for field in REQUIRED_SIGMA_FIELDS if field not in rule]
    if missing:
        return {"valid": False, "rule": rule, "errors": [f"Missing required Sigma fields: {missing}"]}

    return {"valid": True, "rule": rule, "errors": []}


def _parse_ts(ts_str: str, year: int = 2026) -> float | None:
    try:
        return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S").timestamp()
    except (TypeError, ValueError):
        return None


def evaluate_password_spray_rule(
    events: List[Dict[str, Any]],
    distinct_user_threshold: int = 5,
    window_seconds: int = 60,
) -> List[Dict[str, Any]]:
    """Simulate the Sigma aggregation condition: count(distinct username) by src_ip >= N within Ts."""
    failures_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        raw = ev.get("raw_line", "")
        if "Failed password for" in raw and ev.get("src_ip") and ev.get("username"):
            failures_by_ip[ev["src_ip"]].append(ev)

    alerts: List[Dict[str, Any]] = []
    for src_ip, ip_events in failures_by_ip.items():
        timed = []
        for ev in ip_events:
            t = _parse_ts(ev.get("timestamp_str", ""))
            if t is not None:
                timed.append((t, ev))
        timed.sort(key=lambda x: x[0])

        # Sliding window over sorted timestamps
        for idx, (start_t, _) in enumerate(timed):
            window_users = set()
            window_lines = []
            for t, ev in timed[idx:]:
                if t - start_t <= window_seconds:
                    window_users.add(ev["username"])
                    window_lines.append(ev["line_number"])
                else:
                    break
            if len(window_users) >= distinct_user_threshold:
                alerts.append(
                    {
                        "src_ip": src_ip,
                        "distinct_usernames": sorted(window_users),
                        "distinct_count": len(window_users),
                        "window_seconds": window_seconds,
                        "matching_lines": window_lines,
                    }
                )
                break

    return alerts
