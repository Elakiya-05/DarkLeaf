# Operation DarkLeaf — Phase 4 Evidence Correlation Summary

## Cross-Phase Correlations
| Indicator | Value | Sources | Confidence |
|---|---|---|---|
| External C2 / Attacker IP | `45.77.201.9` | evidence_network.pcap; evidence_auth.log; evidence_disk.img | **confirmed** |
| Account Username | `backup_svc` | evidence_network.pcap; evidence_auth.log; evidence_disk.img | **confirmed** |
| C2 URI & Payload Path | `/gate.php` | evidence_network.pcap; evidence_auth.log; evidence_disk.img | **confirmed** |
| Internal Network Topology | `Scanner=10.10.0.50, Target=10.10.0.20, BeaconHost=10.10.0.12` | evidence_network.pcap | **strongly_supported** |
| Staged Data & Exfiltration Claim | `customers.csv, payroll_2026.xlsx, vpn_keys.zip` | evidence_disk.img | **unverified** |

## MITRE ATT&CK Mapping
| Tactic | Technique | Evidence | Confidence |
|---|---|---|---|
| Discovery | T1046 — Network Service Discovery | evidence_network.pcap Packets #1-#23 (10.10.0.50 -> 10.10.0.20) | **confirmed** |
| Credential Access | T1110 — Brute Force (Password Spraying) | evidence_auth.log Lines #7-#16 (from 45.77.201.9) | **confirmed** |
| Initial Access | T1078 — Valid Accounts | evidence_auth.log Line #17 (Accepted password for backup_svc from 45.77.201.9) | **confirmed** |
| Privilege Escalation | T1548 — Abuse Elevation Control Mechanism (Sudo) | evidence_auth.log Lines #18-#19 | **confirmed** |
| Persistence | T1053 — Scheduled Task/Job (Cron) | evidence_auth.log Line #20 (CRON[4252]) | **confirmed** |
| Command and Control | T1071 — Application Layer Protocol (HTTP) | evidence_network.pcap Packets #33-#61 (10.10.0.12 -> 45.77.201.9) | **confirmed** |
| Collection | T1074 — Data Staged | evidence_disk.img deleted ?TAGING.TXT (cluster #4, offset 19968 bytes) | **strongly_supported** |
