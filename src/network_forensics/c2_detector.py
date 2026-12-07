"""Command-and-Control (C2) beacon detection and Base64 header decoding."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import statistics
from collections import defaultdict
from typing import Any, Dict, List, Tuple

BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/]{8,}={0,2}$")


def is_external_ip(ip_str: str) -> bool:
    """Return True if the IPv4/IPv6 address is globally routable (non-private)."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False


def decode_base64_value(encoded: str) -> Dict[str, Any]:
    """Safely decode a Base64-encoded string without raising on invalid input."""
    if not isinstance(encoded, str) or not encoded.strip():
        return {
            "valid": False,
            "encoded": encoded,
            "decoded": None,
            "error": "Empty or non-string input",
        }
    cleaned = encoded.strip()
    if len(cleaned) % 4 != 0:
        return {
            "valid": False,
            "encoded": cleaned,
            "decoded": None,
            "error": "Invalid Base64 length (not a multiple of 4)",
        }
    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
        decoded_text = raw_bytes.decode("utf-8")
        return {
            "valid": True,
            "encoded": cleaned,
            "decoded": decoded_text,
            "error": None,
        }
    except (binascii.Error, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "encoded": cleaned,
            "decoded": None,
            "error": str(exc),
        }


def calculate_beacon_intervals(timestamps: List[float]) -> Dict[str, Any]:
    """Calculate interval deltas and summary statistics for sorted beacon timestamps."""
    if len(timestamps) < 2:
        return {
            "count": len(timestamps),
            "intervals_seconds": [],
            "mean_interval_seconds": None,
            "min_interval_seconds": None,
            "max_interval_seconds": None,
            "stdev_interval_seconds": None,
        }

    ordered = sorted(float(ts) for ts in timestamps)
    deltas = [round(ordered[i] - ordered[i - 1], 6) for i in range(1, len(ordered))]
    return {
        "count": len(ordered),
        "intervals_seconds": deltas,
        "mean_interval_seconds": round(statistics.mean(deltas), 3),
        "min_interval_seconds": round(min(deltas), 3),
        "max_interval_seconds": round(max(deltas), 3),
        "stdev_interval_seconds": round(statistics.stdev(deltas), 3) if len(deltas) > 1 else 0.0,
    }


def _parse_http_request(payload_text: str) -> Dict[str, Any]:
    """Extract HTTP method, path, and headers from a raw HTTP request payload."""
    lines = payload_text.replace("\r\n", "\n").split("\n")
    request_line = lines[0].strip() if lines else ""
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, val = line.split(":", 1)
            headers[key.strip()] = val.strip()
    return {
        "request_line": request_line,
        "headers": headers,
    }


def detect_c2_beacons(
    packets: List[Dict[str, Any]],
    min_beacons: int = 3,
) -> List[Dict[str, Any]]:
    """Detect repeated outbound HTTP communications to external IPs and decode Base64 headers."""
    grouped: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = defaultdict(list)

    for pkt in packets:
        if pkt.get("protocol") != "TCP":
            continue
        payload = pkt.get("payload_text", "")
        if not payload:
            continue
        if not (payload.startswith("GET ") or payload.startswith("POST ") or payload.startswith("HEAD ")):
            continue
        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        dst_port = int(pkt.get("dst_port", 0))
        if is_external_ip(dst_ip) and not is_external_ip(src_ip):
            grouped[(src_ip, dst_ip, dst_port)].append(pkt)

    beacons: List[Dict[str, Any]] = []
    for (internal_host, c2_ip, dst_port), pkt_list in grouped.items():
        if len(pkt_list) < min_beacons:
            continue

        ordered = sorted(pkt_list, key=lambda x: x["timestamp_epoch"])
        timestamps = [p["timestamp_epoch"] for p in ordered]
        interval_stats = calculate_beacon_intervals(timestamps)

        suspicious_headers: Dict[str, str] = {}
        decoded_indicators: List[Dict[str, Any]] = []
        request_paths: List[str] = []
        seen_encoded: set[str] = set()

        for pkt in ordered:
            parsed = _parse_http_request(pkt.get("payload_text", ""))
            if parsed["request_line"] and parsed["request_line"] not in request_paths:
                request_paths.append(parsed["request_line"])
            for h_name, h_val in parsed["headers"].items():
                suspicious_headers[h_name] = h_val
                if BASE64_CANDIDATE_RE.match(h_val) and h_val not in seen_encoded:
                    decoded = decode_base64_value(h_val)
                    if decoded["valid"]:
                        seen_encoded.add(h_val)
                        decoded_indicators.append(
                            {
                                "header": h_name,
                                "encoded_value": h_val,
                                "decoded_value": decoded["decoded"],
                                "packet_number": pkt["packet_number"],
                            }
                        )

        hidden_domain = decoded_indicators[0]["decoded_value"] if decoded_indicators else None
        beacons.append(
            {
                "internal_host": internal_host,
                "c2_ip": c2_ip,
                "c2_port": dst_port,
                "beacon_count": len(ordered),
                "packet_numbers": [p["packet_number"] for p in ordered],
                "first_seen_epoch": timestamps[0],
                "last_seen_epoch": timestamps[-1],
                "first_seen_utc": ordered[0]["timestamp_utc"],
                "last_seen_utc": ordered[-1]["timestamp_utc"],
                "interval_stats": interval_stats,
                "request_lines": request_paths,
                "http_headers": suspicious_headers,
                "decoded_indicators": decoded_indicators,
                "hidden_c2_domain": hidden_domain,
            }
        )

    return beacons
