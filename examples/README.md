# Example Output

This folder contains **sample alerts and incident reports** produced by the Threat Detection Engine. They show what you get when you run `python main.py` with the included log files.

## Contents

| File | Description |
|------|-------------|
| `example_alert_brute_force.json` | Sample JSON alert for a brute-force login detection (MITRE T1110). |
| `example_alert_powershell.json` | Sample JSON alert for a suspicious PowerShell execution (MITRE T1059.001). |
| `example_report_brute_force.md` | Sample incident report for a brute-force incident (timeline, IOCs, remediation). |
| `example_report_powershell.md` | Sample incident report for a suspicious PowerShell incident (command, why it’s suspicious, remediation). |

## Input Logs

The **input logs** used to generate these kinds of outputs are in the repo under **`logs/`**:

- **`logs/windows_security.log`** — Windows failed logons (EventID 4625) and process execution lines (PowerShell).
- **`logs/linux_auth.log`** — Linux failed SSH/password entries.

Run `python main.py` to parse those logs, run detection, and generate new alerts and reports in `alerts/` and `reports/`.
