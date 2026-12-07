# Operation DarkLeaf — Project Progress

## Phase Status

| Phase | Name | Status | Test Results | Notes |
|---|---|---|---|---|
| Phase 0 | Project Initialization | Completed | 5/5 Passed | Structure, manifest, SHA-256 verification, and tests complete |
| Phase 1 | Network Forensics | Completed | 11/11 Passed | Attacker IP, open ports, FTP creds, C2 beacon & Base64 decoded |
| Phase 2 | SSH Log Forensics | Completed | 11/11 Passed | Password spray, backup_svc compromise, sudo->root, cron C2 persistence |
| Phase 3 | Disk Forensics | Completed | 11/11 Passed | FAT12 verified, ?TAGING.TXT recovered, FLAG & staged files extracted |
| Phase 4 | Evidence Correlation & Attack Reconstruction | Completed | 11/11 Passed | 5 correlations, 10 timeline events, 7 MITRE mappings, Kill Chain |
| Phase 5 | Interactive Cybersecurity Dashboard | Completed | 12/12 Passed | 11-page SOC Streamlit + Plotly dashboard, redaction, PDF export |
| Phase 6 | Bonus Security Engineering | Completed | 12/12 Passed | Base64 analyzer, Sigma spray rule & evaluator, IR playbook |
| Phase 7 | Professional PDF Report | Completed | 10/10 Passed | 16-page sanitized ReportLab PDF, 15 screenshots, validated |
| Phase 8 | GitHub & Deployment | Completed | 8/8 Passed | Sanitized demo, .gitignore, README, 91/91 total QA passed |

## Phase 0 Test Summary

- `TEST 0.1` (`test_0_1_all_evidence_files_exist`): PASSED
- `TEST 0.2` (`test_0_2_evidence_files_open_readonly`): PASSED
- `TEST 0.3` (`test_0_3_sha256_calculations_work`): PASSED
- `TEST 0.4` (`test_0_4_missing_evidence_raises_clear_error`): PASSED
- `TEST 0.5` (`test_0_5_project_imports_without_errors`): PASSED

## Tool Availability Notes

- `python` 3.13.1, `pytest` 8.3.4, `pandas`, `streamlit`, `plotly`, `PyYAML`, `certutil` are available.
- `tshark`, `wireshark`, `fls`, `icat`, `mmls`, `fsstat` are not installed on PATH; Python-based forensic parsers will be used where CLI tools are unavailable.
- `scapy`, `reportlab`, and `matplotlib` are listed in `requirements.txt` and will need installation for later phases.

## Evidence References & Verified Hashes

- `data/private_evidence/evidence_network.pcap` (6,636 bytes) — SHA-256: `32e692e63c7291cc2ea697f579eebc5ffb4ce10904fc13b7da8e4380dc1903e4`
- `data/private_evidence/evidence_auth.log` (2,430 bytes) — SHA-256: `c68af04453b19584104862623f23a90b15469f71b4105584bc9ab36997c89cf1`
- `data/private_evidence/evidence_disk.img` (4,194,304 bytes) — SHA-256: `048d855597d5345e58498caa71e8959862c694f38b7392ead7aac342998162de` (Matches expected hash)
- `data/private_evidence/Operation_DarkLeaf_Challenge.pdf` (546,045 bytes) — SHA-256: `d13f84a7e5684ededd9b77c542e80693aed582f9cae66a81352849780a56a224`
