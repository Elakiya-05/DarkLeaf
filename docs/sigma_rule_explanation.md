# Sigma Rule Explanation — SSH Password Spraying (`darkleaf_password_spray.yml`)

## 1. Rule Overview
- **File**: `detection/darkleaf_password_spray.yml`
- **Title**: SSH Password Spraying Across Multiple Accounts
- **MITRE ATT&CK**: Credential Access — `T1110` (Brute Force / Password Spraying)
- **Log Source**: `product: linux`, `service: sshd`

## 2. Detection Logic & Why It Catches Operation DarkLeaf
In `evidence_auth.log` (Lines `#7`–`#16`), external IP `45.77.201.9` generated **10 failed SSH password attempts** across **10 distinct usernames** (`admin`, `root`, `test`, `oracle`, `postgres`, `git`, `jenkins`, `tomcat`, `ftp`, `backup_svc`) within **18 seconds** (`Dec 01 02:41:01` to `02:41:19`).

A naive single-event rule matching `Failed password for` would alert on every isolated typo. Instead, this rule uses an aggregation condition:
- `timeframe: 60s`
- `condition: selection | count(distinct username) by src_ip >= 5`

Because `45.77.201.9` hits 10 distinct usernames in 18 seconds (exceeding the threshold of 5 within 60s), the rule triggers on the DarkLeaf spray while ignoring isolated single-user login failures.

## 3. Assumptions, Validation & Backend Limitations
- **Field Extraction Assumption**: The SIEM/log pipeline must extract `src_ip` and `username` from standard OpenSSH syslog messages (`Failed password for [invalid user] <username> from <src_ip> port <port>`).
- **Backend Compatibility**: Standard Sigma aggregation (`| count(distinct ...) by ...`) requires a backend or Sigma correlation rule engine that supports stateful time-windowed aggregations (e.g., Splunk, Elasticsearch/Kibana, or Sigma Correlations).
- **Validation Scope**: `sigma-cli` / `pySigma` is not installed in this environment; YAML syntax and required Sigma schema fields were validated via PyYAML (`src/security/sigma_evaluator.py`), and the aggregation logic was verified against synthetic fixtures and `evidence_auth.log` in `tests/test_sigma_rule.py`.
