"""Phase 1 automated tests: Network forensics with synthetic PCAP fixtures and evidence verification."""

from pathlib import Path

import pytest
from scapy.all import IP, Raw, TCP, wrpcap

from config.settings import EVIDENCE_FILES
from src.network_forensics.c2_detector import (
    calculate_beacon_intervals,
    decode_base64_value,
    detect_c2_beacons,
)
from src.network_forensics.packet_analyzer import (
    PcapAnalysisError,
    extract_ftp_credentials,
    load_pcap,
    run_network_forensics,
)
from src.network_forensics.port_scanner_detector import (
    detect_port_scans,
    identify_syn_ack_packets,
    identify_syn_packets,
)


def _build_synthetic_pcap(path: Path) -> Path:
    """Create a synthetic PCAP containing a port scan, FTP login, and C2 beacons."""
    pkts = []
    # Port scan: 192.168.1.99 -> 192.168.1.10 (ports 22 open, 80 open, 443 closed)
    p1 = IP(src="192.168.1.99", dst="192.168.1.10") / TCP(sport=40001, dport=22, flags="S")
    p1.time = 1000.0
    p2 = IP(src="192.168.1.10", dst="192.168.1.99") / TCP(sport=22, dport=40001, flags="SA")
    p2.time = 1000.1
    p3 = IP(src="192.168.1.99", dst="192.168.1.10") / TCP(sport=40002, dport=80, flags="S")
    p3.time = 1000.2
    p4 = IP(src="192.168.1.10", dst="192.168.1.99") / TCP(sport=80, dport=40002, flags="SA")
    p4.time = 1000.3
    p5 = IP(src="192.168.1.99", dst="192.168.1.10") / TCP(sport=40003, dport=443, flags="S")
    p5.time = 1000.4
    p6 = IP(src="192.168.1.10", dst="192.168.1.99") / TCP(sport=443, dport=40003, flags="RA")
    p6.time = 1000.5
    pkts.extend([p1, p2, p3, p4, p5, p6])

    # FTP login: 192.168.1.20 -> 192.168.1.10:21
    f1 = (
        IP(src="192.168.1.20", dst="192.168.1.10")
        / TCP(sport=51000, dport=21, flags="PA")
        / Raw(load=b"USER test_user\r\n")
    )
    f1.time = 1010.0
    f2 = (
        IP(src="192.168.1.20", dst="192.168.1.10")
        / TCP(sport=51000, dport=21, flags="PA")
        / Raw(load=b"PASS TestPass123!\r\n")
    )
    f2.time = 1010.2
    f3 = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=21, dport=51000, flags="PA")
        / Raw(load=b"230 Login successful\r\n")
    )
    f3.time = 1010.4
    pkts.extend([f1, f2, f3])

    # C2 beacons: 192.168.1.20 -> 93.184.216.34:80 every 15.0s
    # "c2.example.org" base64 -> YzIuZXhhbXBsZS5vcmc=
    for idx, ts in enumerate([1100.0, 1115.0, 1130.0, 1145.0]):
        b = (
            IP(src="192.168.1.20", dst="93.184.216.34")
            / TCP(sport=52000 + idx, dport=80, flags="PA")
            / Raw(
                load=b"GET /ping HTTP/1.1\r\nHost: decoy.local\r\nX-Update: YzIuZXhhbXBsZS5vcmc=\r\n\r\n"
            )
        )
        b.time = ts
        pkts.append(b)

    wrpcap(str(path), pkts)
    return path


def test_1_1_valid_pcap_loads_successfully(tmp_path: Path) -> None:
    """TEST 1.1: Valid PCAP file loads successfully."""
    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    assert len(records) == 13
    assert records[0]["packet_number"] == 1
    assert records[0]["src_ip"] == "192.168.1.99"


def test_1_2_invalid_pcap_rejected_gracefully(tmp_path: Path) -> None:
    """TEST 1.2: Invalid PCAP file is rejected gracefully."""
    bad_file = tmp_path / "corrupt.pcap"
    bad_file.write_bytes(b"NOT_A_VALID_PCAP_HEADER_1234567890")
    with pytest.raises(PcapAnalysisError):
        load_pcap(bad_file)

    with pytest.raises(PcapAnalysisError, match="not found"):
        load_pcap(tmp_path / "does_not_exist.pcap")


def test_1_3_tcp_syn_packets_identified(tmp_path: Path) -> None:
    """TEST 1.3: TCP SYN packets are identified correctly."""
    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    syns = identify_syn_packets(records)
    assert len(syns) == 3
    assert [p["dst_port"] for p in syns] == [22, 80, 443]


def test_1_4_syn_ack_distinguished_from_syn(tmp_path: Path) -> None:
    """TEST 1.4: SYN-ACK responses are correctly distinguished from SYN packets."""
    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    syns = identify_syn_packets(records)
    syn_acks = identify_syn_ack_packets(records)
    assert len(syn_acks) == 2
    assert {p["packet_number"] for p in syns}.isdisjoint(
        {p["packet_number"] for p in syn_acks}
    )


def test_1_5_open_ports_derived_from_matching_traffic(tmp_path: Path) -> None:
    """TEST 1.5: Open ports are derived from actual matching traffic."""
    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    scan_res = detect_port_scans(records, min_ports_threshold=3)
    assert len(scan_res["scanners"]) == 1
    scanner = scan_res["scanners"][0]
    assert scanner["attacker_ip"] == "192.168.1.99"
    assert scanner["target_ip"] == "192.168.1.10"
    assert [op["port"] for op in scanner["open_ports"]] == [22, 80]
    assert scanner["closed_ports"] == [443]


def test_1_6_ftp_user_and_pass_extracted(tmp_path: Path) -> None:
    """TEST 1.6: FTP USER and PASS commands are extracted correctly from synthetic PCAP."""
    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    ftp = extract_ftp_credentials(records)
    assert len(ftp) == 1
    assert ftp[0]["username"] == "test_user"
    assert ftp[0]["password"] == "TestPass123!"
    assert ftp[0]["login_success"] is True


def test_1_7_base64_decoder_known_string() -> None:
    """TEST 1.7: Base64 decoder correctly decodes a known test string."""
    res = decode_base64_value("YzIuZXhhbXBsZS5vcmc=")
    assert res["valid"] is True
    assert res["decoded"] == "c2.example.org"
    assert res["error"] is None


def test_1_8_invalid_base64_handled_safely() -> None:
    """TEST 1.8: Invalid Base64 input is handled safely."""
    for bad in ["", "not_base64!!!", "abc", "////"]:
        res = decode_base64_value(bad)
        assert res["valid"] is False
        assert res["decoded"] is None


def test_1_9_beacon_interval_calculations_accurate(tmp_path: Path) -> None:
    """TEST 1.9: Beacon interval calculations are accurate using known timestamps."""
    stats = calculate_beacon_intervals([10.0, 25.0, 40.0, 55.0])
    assert stats["intervals_seconds"] == [15.0, 15.0, 15.0]
    assert stats["mean_interval_seconds"] == 15.0
    assert stats["min_interval_seconds"] == 15.0
    assert stats["max_interval_seconds"] == 15.0
    assert stats["stdev_interval_seconds"] == 0.0

    pcap_file = _build_synthetic_pcap(tmp_path / "synthetic.pcap")
    records = load_pcap(pcap_file)
    beacons = detect_c2_beacons(records, min_beacons=3)
    assert len(beacons) == 1
    assert beacons[0]["hidden_c2_domain"] == "c2.example.org"
    assert beacons[0]["interval_stats"]["mean_interval_seconds"] == 15.0


def test_1_10_empty_or_incomplete_pcap_does_not_crash(tmp_path: Path) -> None:
    """TEST 1.10: Empty or incomplete PCAP files do not crash the application."""
    empty_pcap = tmp_path / "empty.pcap"
    empty_pcap.write_bytes(b"")
    records = load_pcap(empty_pcap)
    assert records == []

    summary = run_network_forensics(
        empty_pcap,
        output_dir=tmp_path / "out",
        db_path=tmp_path / "test.db",
    )
    assert summary["total_packets"] == 0
    assert summary["summary_indicators"]["attacker_ip"] == "UNCONFIRMED"


def test_1_11_actual_challenge_pcap_findings(tmp_path: Path) -> None:
    """Verify actual Operation DarkLeaf evidence_network.pcap findings separately."""
    summary = run_network_forensics(
        EVIDENCE_FILES["pcap"],
        output_dir=tmp_path / "actual_out",
        db_path=tmp_path / "actual.db",
        redact_credentials=False,
    )
    ind = summary["summary_indicators"]
    assert ind["attacker_ip"] == "10.10.0.50"
    assert ind["target_server"] == "10.10.0.20"
    assert ind["open_ports"] == [21, 22, 445]
    assert ind["ftp_client_ip"] == "10.10.0.12"
    assert ind["ftp_username"] == "backup_svc"
    assert ind["ftp_password"] == "Spr1ng#Backup2026"
    assert ind["c2_internal_host"] == "10.10.0.12"
    assert ind["c2_ip"] == "45.77.201.9"
    assert ind["c2_hidden_domain"] == "update.darkleaf-c2.net"
    assert 19.5 <= ind["c2_beacon_interval_sec"] <= 20.5
