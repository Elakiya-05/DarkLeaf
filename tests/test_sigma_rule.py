"""Phase 6 automated tests: Base64 C2 analyzer, Sigma rule validation, and IR playbook."""

from pathlib import Path

from config.settings import DETECTION_DIR, DOCS_DIR, EVIDENCE_FILES
from src.log_forensics.ssh_analyzer import parse_ssh_log
from src.security.base64_analyzer import (
    analyze_c2_base64_evidence,
    detect_base64_candidates,
    is_valid_domain,
    safe_decode_base64,
)
from src.security.sigma_evaluator import (
    evaluate_password_spray_rule,
    validate_sigma_yaml,
)


def test_6_1_valid_base64_decoding() -> None:
    """TEST 6.1: Valid Base64 decoding of DarkLeaf C2 header."""
    res = safe_decode_base64("dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA==")
    assert res["valid"] is True
    assert res["decoded_value"] == "update.darkleaf-c2.net"


def test_6_2_invalid_base64_handling() -> None:
    """TEST 6.2: Invalid Base64 input is handled safely without raising."""
    for bad in ["not-valid-b64!!!", "abc", "////"]:
        res = safe_decode_base64(bad)
        assert res["valid"] is False
        assert res["decoded_value"] is None
        assert res["error"] is not None


def test_6_3_empty_input_handling() -> None:
    """TEST 6.3: Empty or whitespace Base64 input is rejected safely."""
    for empty in ["", "   "]:
        res = safe_decode_base64(empty)
        assert res["valid"] is False
        assert res["decoded_value"] is None
    assert detect_base64_candidates("") == []


def test_6_4_decoded_domain_validation() -> None:
    """TEST 6.4: Decoded domain validation distinguishes valid domains from noise."""
    assert is_valid_domain("update.darkleaf-c2.net") is True
    assert is_valid_domain("not a domain!") is False
    assert is_valid_domain("localhost") is False


def test_6_5_original_encoded_value_preservation() -> None:
    """TEST 6.5: Original encoded value is preserved alongside decoded result."""
    encoded = "dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA=="
    res = safe_decode_base64(encoded)
    assert res["original_encoded"] == encoded
    candidates = detect_base64_candidates(f"X-Update: {encoded}")
    assert encoded in candidates


def test_6_6_evidence_reference_preservation(tmp_path: Path) -> None:
    """TEST 6.6: Evidence references are preserved in Base64 analysis outputs."""
    ref = "evidence_network.pcap Packets #33-#62"
    res = analyze_c2_base64_evidence(evidence_reference=ref, output_dir=tmp_path)
    assert res["evidence_reference"] == ref
    assert res["decoding_result"]["evidence_reference"] == ref
    assert (tmp_path / "base64_analysis.json").exists()
    assert (tmp_path / "base64_analysis.txt").exists()


def test_6_7_sigma_yaml_parsing() -> None:
    """TEST 6.7: Sigma YAML parses cleanly."""
    res = validate_sigma_yaml(DETECTION_DIR / "darkleaf_password_spray.yml")
    assert res["valid"] is True
    assert res["errors"] == []


def test_6_8_sigma_rule_required_fields() -> None:
    """TEST 6.8: Sigma rule contains all required metadata, logsource, detection, and tags."""
    res = validate_sigma_yaml(DETECTION_DIR / "darkleaf_password_spray.yml")
    rule = res["rule"]
    assert rule["logsource"]["product"] == "linux"
    assert rule["logsource"]["service"] == "sshd"
    assert "timeframe" in rule["detection"]
    assert "condition" in rule["detection"]
    assert "attack.t1110" in rule["tags"]


def test_6_9_password_spray_aggregation_logic() -> None:
    """TEST 6.9: Aggregation logic detects synthetic spray and actual evidence_auth.log spray."""
    events = parse_ssh_log(EVIDENCE_FILES["auth_log"])
    alerts = evaluate_password_spray_rule(events, distinct_user_threshold=5, window_seconds=60)
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "45.77.201.9"
    assert alerts[0]["distinct_count"] == 10


def test_6_10_isolated_failures_not_triggering() -> None:
    """TEST 6.10: Isolated failed logins or single-user typos do not trigger the spray rule."""
    isolated_events = [
        {
            "line_number": 1,
            "timestamp_str": "Dec 01 01:00:00",
            "src_ip": "10.10.0.44",
            "username": "priya",
            "raw_line": "Dec 01 01:00:00 srv sshd[1]: Failed password for priya from 10.10.0.44 port 50001 ssh2",
        },
        {
            "line_number": 2,
            "timestamp_str": "Dec 01 01:00:05",
            "src_ip": "10.10.0.44",
            "username": "priya",
            "raw_line": "Dec 01 01:00:05 srv sshd[2]: Failed password for priya from 10.10.0.44 port 50002 ssh2",
        },
        {
            "line_number": 3,
            "timestamp_str": "Dec 01 01:00:10",
            "src_ip": "10.10.0.44",
            "username": "ops",
            "raw_line": "Dec 01 01:00:10 srv sshd[3]: Failed password for ops from 10.10.0.44 port 50003 ssh2",
        },
    ]
    alerts = evaluate_password_spray_rule(isolated_events, distinct_user_threshold=5, window_seconds=60)
    assert alerts == []


def test_6_11_incident_response_playbook_sections() -> None:
    """TEST 6.11: Incident response playbook contains all six PICERL stages and key actions."""
    pb_path = DOCS_DIR / "darkleaf_incident_response_playbook.md"
    assert pb_path.exists()
    text = pb_path.read_text(encoding="utf-8")
    for stage in [
        "Preparation",
        "Identification",
        "Containment",
        "Eradication",
        "Recovery",
        "Lessons Learned",
    ]:
        assert stage in text
    assert "backup_svc" in text
    assert "45.77.201.9" in text
    assert "crontab" in text.lower()


def test_6_12_sensitive_data_redaction_in_bonus_docs() -> None:
    """TEST 6.12: Recovered password and challenge flag do not appear in bonus docs or Sigma rule."""
    files_to_check = [
        DETECTION_DIR / "darkleaf_password_spray.yml",
        DOCS_DIR / "sigma_rule_explanation.md",
        DOCS_DIR / "darkleaf_incident_response_playbook.md",
        DOCS_DIR / "bonus_security_engineering.md",
    ]
    for fpath in files_to_check:
        content = fpath.read_text(encoding="utf-8")
        assert "Spr1ng#Backup2026" not in content
        assert "FLAG{" not in content
        assert "br1ghtleaf_pwn3d_by_darkleaf" not in content
