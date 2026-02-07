# Python-Based Threat Detection & Log Analysis Engine (Mini SIEM)

A beginner-friendly, rule-based **Security Operations Center (SOC)** style project that parses system logs, detects threats (brute-force logins and suspicious PowerShell), and generates alerts and incident reports with **MITRE ATT&CK** mapping.

Ideal for **cybersecurity portfolios**, **SOC analyst interviews**, and learning log analysis and detection engineering.

---

## Features

- **Log parsing** — Windows security logs (failed logon, process execution) and Linux auth logs (failed SSH/password)
- **Brute-force detection** — Alerts when the same IP has too many failed logins within a time window
- **Suspicious PowerShell detection** — Flags living-off-the-land style commands (`-enc`, `ExecutionPolicy Bypass`, `IEX`, `DownloadString`)
- **Alert generation** — Terminal output + JSON files per alert
- **Incident reports** — Markdown reports with summary, timeline/IOCs, MITRE mapping, impact, and remediation
- **MITRE ATT&CK** — Maps detections to **T1110** (Brute Force) and **T1059.001** (PowerShell)
- **Standard library only** — No external dependencies; Python 3 only

---

## What’s Included (for GitHub)

- **Sample logs** in `logs/` — `windows_security.log` and `linux_auth.log` with realistic failed-login and PowerShell entries so the engine produces alerts out of the box.
- **Example output** in `examples/` — Sample alert JSON and incident reports (brute-force and PowerShell) so visitors can see the format without running the tool.

---

## Project Structure

```
ThreatDetectionEngine/
├── logs/                    # Input log files (included for demo)
│   ├── windows_security.log
│   └── linux_auth.log
├── rules/                   # Detection rules (JSON)
│   ├── brute_force.json
│   └── suspicious_powershell.json
├── mitre/                   # MITRE ATT&CK technique mapping
│   └── mitre_mapping.json
├── utils/
│   └── log_parser.py        # Log parsing logic
├── alerts/                  # Generated alert JSON (created on run)
├── reports/                 # Generated incident reports (created on run)
├── examples/                # Sample alerts & reports (committed for demo)
│   ├── example_alert_brute_force.json
│   ├── example_alert_powershell.json
│   ├── example_report_brute_force.md
│   ├── example_report_powershell.md
│   └── README.md
├── main.py                  # Entry point
├── HOW_IT_WORKS.md          # Detailed project guide
└── README.md
```

---

## Prerequisites

- **Python 3.6+** (no pip packages required)

---

## Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/YOUR_USERNAME/ThreatDetectionEngine.git
   cd ThreatDetectionEngine
   ```

2. **Run the engine**
   ```bash
   python main.py
   ```

3. **Check output**
   - Alerts are printed in the terminal.
   - JSON alerts are saved in `alerts/`.
   - Incident reports (Markdown) are saved in `reports/`.

---

## What You’ll See

- **Parsed events** — Count of failed-login and PowerShell/process events from the logs.
- **Detection results** — Number of brute-force incidents and suspicious PowerShell executions.
- **Per alert** — Alert type, source IP (or process/command), MITRE technique, and paths to saved JSON and report.

Sample logs under `logs/` include both normal and malicious-looking activity so you get alerts as soon as you run `main.py`.

---

## MITRE ATT&CK Mapping

| Technique ID  | Name                    | Tactic             | Used for              |
|---------------|-------------------------|--------------------|------------------------|
| **T1110**     | Brute Force             | Credential Access  | Brute-force logins     |
| **T1059.001** | PowerShell              | Execution          | Suspicious PowerShell  |

Technique names and descriptions are stored in `mitre/mitre_mapping.json` and are included in every alert and report.

---

## Documentation

- **[HOW_IT_WORKS.md](HOW_IT_WORKS.md)** — Explains flow, which file stores what, and how detection and MITRE mapping work.
- **[examples/README.md](examples/README.md)** — Describes the sample alerts and reports included in the repo.

---

## License

MIT (or your preferred license). Feel free to use and adapt for learning and portfolios.
