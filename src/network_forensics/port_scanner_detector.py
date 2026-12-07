"""Port scan and open-port detection from parsed TCP/IP packet records."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

WELL_KNOWN_SERVICES: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Alt",
}


def _is_syn_only(flags: str) -> bool:
    """Return True when TCP flags indicate SYN without ACK."""
    return "S" in flags and "A" not in flags and "R" not in flags


def _is_syn_ack(flags: str) -> bool:
    """Return True when TCP flags indicate SYN+ACK."""
    return "S" in flags and "A" in flags and "R" not in flags


def _is_rst(flags: str) -> bool:
    """Return True when TCP flags indicate RST."""
    return "R" in flags


def identify_syn_packets(packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return all TCP SYN packets (excluding SYN-ACK)."""
    return [
        pkt
        for pkt in packets
        if pkt.get("protocol") == "TCP" and _is_syn_only(pkt.get("tcp_flags", ""))
    ]


def identify_syn_ack_packets(packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return all TCP SYN-ACK response packets."""
    return [
        pkt
        for pkt in packets
        if pkt.get("protocol") == "TCP" and _is_syn_ack(pkt.get("tcp_flags", ""))
    ]


def detect_port_scans(
    packets: List[Dict[str, Any]],
    min_ports_threshold: int = 3,
) -> Dict[str, Any]:
    """Detect TCP SYN scanning activity and confirm open ports via SYN-ACK replies."""
    syn_packets = identify_syn_packets(packets)
    syn_ack_packets = identify_syn_ack_packets(packets)

    # Index SYN-ACKs by (server_ip, server_port, client_ip, client_port)
    syn_ack_index: Dict[Tuple[str, int, str, int], Dict[str, Any]] = {}
    for pkt in syn_ack_packets:
        key = (pkt["src_ip"], int(pkt["src_port"]), pkt["dst_ip"], int(pkt["dst_port"]))
        syn_ack_index[key] = pkt

    # Index RSTs by (server_ip, server_port, client_ip, client_port)
    rst_index: Dict[Tuple[str, int, str, int], Dict[str, Any]] = {}
    for pkt in packets:
        if pkt.get("protocol") == "TCP" and _is_rst(pkt.get("tcp_flags", "")):
            key = (pkt["src_ip"], int(pkt["src_port"]), pkt["dst_ip"], int(pkt["dst_port"]))
            rst_index[key] = pkt

    # Group SYN probes by (src_ip, dst_ip)
    probes_by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for pkt in syn_packets:
        probes_by_pair[(pkt["src_ip"], pkt["dst_ip"])].append(pkt)

    scanners: List[Dict[str, Any]] = []
    for (src_ip, dst_ip), probe_list in probes_by_pair.items():
        probed_ports: Set[int] = {int(p["dst_port"]) for p in probe_list}
        if len(probed_ports) < min_ports_threshold:
            continue

        open_ports: List[Dict[str, Any]] = []
        closed_ports: List[int] = []
        probe_records: List[Dict[str, Any]] = []

        for probe in sorted(probe_list, key=lambda x: x["packet_number"]):
            dport = int(probe["dst_port"])
            sport = int(probe["src_port"])
            resp_key = (dst_ip, dport, src_ip, sport)
            syn_ack = syn_ack_index.get(resp_key)
            rst = rst_index.get(resp_key)

            status = "FILTERED"
            resp_pkt_num = None
            resp_ts = None
            if syn_ack:
                status = "OPEN"
                resp_pkt_num = syn_ack["packet_number"]
                resp_ts = syn_ack["timestamp_utc"]
                open_ports.append(
                    {
                        "port": dport,
                        "service": WELL_KNOWN_SERVICES.get(dport, "Unknown"),
                        "syn_packet": probe["packet_number"],
                        "syn_ack_packet": resp_pkt_num,
                        "timestamp": probe["timestamp_epoch"],
                        "timestamp_utc": probe["timestamp_utc"],
                    }
                )
            elif rst:
                status = "CLOSED"
                resp_pkt_num = rst["packet_number"]
                resp_ts = rst["timestamp_utc"]
                closed_ports.append(dport)

            probe_records.append(
                {
                    "syn_packet": probe["packet_number"],
                    "timestamp_epoch": probe["timestamp_epoch"],
                    "timestamp_utc": probe["timestamp_utc"],
                    "src_port": sport,
                    "dst_port": dport,
                    "service": WELL_KNOWN_SERVICES.get(dport, "Unknown"),
                    "status": status,
                    "response_packet": resp_pkt_num,
                    "response_timestamp_utc": resp_ts,
                }
            )

        scanners.append(
            {
                "attacker_ip": src_ip,
                "target_ip": dst_ip,
                "total_syn_probes": len(probe_list),
                "unique_ports_probed": sorted(probed_ports),
                "open_ports": open_ports,
                "closed_ports": sorted(set(closed_ports)),
                "start_packet": min(p["packet_number"] for p in probe_list),
                "end_packet": max(p["packet_number"] for p in probe_list),
                "start_timestamp_epoch": min(p["timestamp_epoch"] for p in probe_list),
                "end_timestamp_epoch": max(p["timestamp_epoch"] for p in probe_list),
                "probes": probe_records,
            }
        )

    return {
        "total_syn_packets": len(syn_packets),
        "total_syn_ack_packets": len(syn_ack_packets),
        "scanners": scanners,
    }
