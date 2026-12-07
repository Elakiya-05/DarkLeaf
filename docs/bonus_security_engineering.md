# Bonus Security Engineering — Operation DarkLeaf

## 1. C2 Domain Obfuscation Analysis (Base64)
- **Evidence**: `evidence_network.pcap` Packets `#33–#62` (`10.10.0.12` → `45.77.201.9:80`)
- **HTTP Request**: `GET /gate.php?id=BL12 HTTP/1.1` with decoy `Host: cdn-mirror.example`
- **Custom Header**: `X-Update: dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA==`
- **Decoded Domain**: `update.darkleaf-c2.net`
- **Implementation**: `src/security/base64_analyzer.py` (`detect_base64_candidates`, `safe_decode_base64`, `analyze_c2_base64_evidence`), generating `results/base64_analysis.json` and `results/base64_analysis.txt`.
- **Key Concept**: Base64 is reversible encoding (RFC 4648), not encryption; it provides zero cryptographic confidentiality.

## 2. Sigma Password Spray Detection
- **Rule**: `detection/darkleaf_password_spray.yml`
- **Explanation**: `docs/sigma_rule_explanation.md`
- **Evaluator**: `src/security/sigma_evaluator.py`
- **Verification**: Validated YAML structure with PyYAML and tested sliding-window aggregation (`>= 5` distinct usernames by `src_ip` within `60s`) against both synthetic fixtures and `evidence_auth.log`.

## 3. Incident Response Playbook
- **Document**: `docs/darkleaf_incident_response_playbook.md`
- **Coverage**: All 6 PICERL phases tailored to `backup_svc`, `appserver01`, `10.10.0.12`, `10.10.0.20`, `45.77.201.9`, and `update.darkleaf-c2.net`.

## 4. Testing & Limitations
- Automated tests in `tests/test_sigma_rule.py` (12 tests) verify Base64 decoding/error handling, Sigma YAML schema, sliding-window spray detection, isolated failure suppression, IR playbook completeness, and sensitive-data redaction.
- Limitation: `sigma-cli` / `pySigma` is not installed; backend-specific Sigma transpilation was not executed.
