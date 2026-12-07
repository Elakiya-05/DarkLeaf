"""Persistence detection for cron modifications and scheduled payload execution."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_REGEX = re.compile(r"https?://[^\s|;\"']+")


def _extract_external_ips(text: str) -> List[str]:
    """Return valid non-private IPv4 addresses found in text."""
    found: List[str] = []
    for match in IP_REGEX.findall(text):
        try:
            addr = ipaddress.ip_address(match)
            if not (addr.is_private or addr.is_loopback or addr.is_link_local):
                if match not in found:
                    found.append(match)
        except ValueError:
            continue
    return found


def detect_persistence(
    events: List[Dict[str, Any]],
    known_c2_ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect cron-based persistence, external payload retrieval, and C2 correlation."""
    c2_set = set(known_c2_ips or [])
    cron_modifications: List[Dict[str, Any]] = []
    cron_executions: List[Dict[str, Any]] = []
    extracted_ips: List[str] = []
    extracted_urls: List[str] = []

    for ev in events:
        etype = ev.get("event_type")
        if etype == "sudo_command":
            cmd = ev.get("sudo_command", "")
            if "crontab" in cmd.lower():
                cron_modifications.append(
                    {
                        "line_number": ev["line_number"],
                        "timestamp": ev["timestamp_str"],
                        "actor": ev.get("username"),
                        "target_user": ev.get("sudo_target_user"),
                        "command": cmd,
                        "raw_line": ev["raw_line"],
                    }
                )
        elif etype == "cron_cmd":
            cmd = ev.get("cron_command", "")
            ext_ips = _extract_external_ips(cmd)
            urls = URL_REGEX.findall(cmd)
            for ip in ext_ips:
                if ip not in extracted_ips:
                    extracted_ips.append(ip)
            for url in urls:
                if url not in extracted_urls:
                    extracted_urls.append(url)

            suspicious_indicators = []
            lower_cmd = cmd.lower()
            if "curl" in lower_cmd or "wget" in lower_cmd:
                suspicious_indicators.append("Remote payload download (curl/wget)")
            if "| bash" in lower_cmd or "| sh" in lower_cmd or "|bash" in lower_cmd:
                suspicious_indicators.append("Direct pipe-to-shell execution")
            if ext_ips:
                suspicious_indicators.append(f"External IP reference: {ext_ips}")

            matched_c2 = [ip for ip in ext_ips if ip in c2_set]
            cron_executions.append(
                {
                    "line_number": ev["line_number"],
                    "timestamp": ev["timestamp_str"],
                    "cron_user": ev.get("cron_user"),
                    "command": cmd,
                    "external_ips": ext_ips,
                    "urls": urls,
                    "matched_known_c2_ips": matched_c2,
                    "suspicious_indicators": suspicious_indicators,
                    "is_suspicious": bool(suspicious_indicators),
                    "raw_line": ev["raw_line"],
                }
            )

    matched_c2_all = [ip for ip in extracted_ips if ip in c2_set]
    return {
        "persistence_detected": bool(cron_modifications or any(e["is_suspicious"] for e in cron_executions)),
        "cron_modifications": cron_modifications,
        "cron_executions": cron_executions,
        "external_ips": extracted_ips,
        "urls": extracted_urls,
        "c2_correlation_matches": matched_c2_all,
    }
