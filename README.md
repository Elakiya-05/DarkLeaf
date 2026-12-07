# Operation DarkLeaf — Digital Forensics & Threat Investigation Platform

**Tekloomy Internship Project by Elakiya Mayilswamy**

An evidence-driven digital forensics, threat investigation, correlation, and reporting platform built around the **Operation DarkLeaf** cybersecurity investigation challenge.

## Architecture

```text
+-------------------------------------------------------------------+
|                EVIDENCE LAYER (Read-Only, Gitignored)              |
|  evidence_network.pcap | evidence_auth.log | evidence_disk.img    |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                   FORENSIC ANALYSIS ENGINES (src/)                |
|  - network_forensics : Scapy PCAP, SYN/SYN-ACK, FTP, C2 & Base64  |
|  - log_forensics     : SSH password spray, sudo PrivEsc, CRON     |
|  - disk_forensics    : SHA-256, FAT12 parser, deleted recovery    |
|  - correlation       : Cross-phase matrix, timeline, MITRE ATT&CK |
|  - security          : Base64 analyzer & Sigma rule evaluator     |
|  - reporting         : 16-page ReportLab PDF + sanitized exports  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|             STREAMLIT SOC DASHBOARD (app.py & dashboard/)          |
|  11 interactive pages | Plotly charts | Redacted demo fallback     |
+-------------------------------------------------------------------+
```

## Key Features
- **Network Forensics**: TCP SYN port-scan detection (`10.10.0.50` → `10.10.0.20`), SYN-ACK open ports (`21, 22, 445`), plaintext FTP extraction, HTTP C2 beaconing (`45.77.201.9`), and Base64 header decoding (`update.darkleaf-c2.net`).
- **SSH Log Forensics**: Password-spray detection (`45.77.201.9` across 10 accounts), compromised `backup_svc` login, `sudo` privilege escalation, and root `CRON` persistence.
- **Disk Forensics**: SHA-256 verification, raw FAT12 parsing, and read-only recovery of deleted `?TAGING.TXT` (`STAGING.TXT`).
- **Correlation & MITRE ATT&CK**: Unified timeline preserving timestamp caveats, 5 cross-phase correlations, and 7 MITRE ATT&CK techniques.
- **11-Page SOC Dashboard**: Dark-navy & cyan Streamlit + Plotly interface with automatic sensitive-data redaction and PDF export.
- **Security Engineering**: Sigma password-spray rule (`detection/darkleaf_password_spray.yml`), Base64 analyzer, and PICERL Incident Response Playbook.

## Installation & Local Execution

```bash
git clone <your-repo-url>
cd Operation_DarkLeaf
pip install -r requirements.txt
streamlit run app.py
```

## Running Automated Tests

```bash
python -m pytest tests/ -v
```

## Deployment (Streamlit Community Cloud)
1. Push the repository to GitHub (`.gitignore` excludes `data/private_evidence/`, raw `.pcap`/`.img`/`.log` files, recovered artifacts, and unredacted reports).
2. Connect the GitHub repository in [Streamlit Community Cloud](https://share.streamlit.io/), set the main file path to `app.py`, and deploy.
3. The dashboard automatically loads `results/sanitized_demo/` when private raw results are absent, ensuring zero exposure of plaintext passwords or challenge flags.
