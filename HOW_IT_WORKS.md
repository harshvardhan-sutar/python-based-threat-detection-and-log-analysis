# How This Project Works

A simple guide to the **Python-Based Threat Detection & Log Analysis Engine (Mini SIEM)** — what each part does, where data lives, and how everything fits together.

---

## What Does This Project Do?

The project acts like a **mini Security Operations Center (SOC)** tool. It:

1. **Reads** log files (Windows and Linux style).
2. **Looks for** two types of bad behavior:
   - **Brute-force logins** — too many failed logins from the same IP in a short time.
   - **Suspicious PowerShell** — PowerShell commands that attackers often abuse.
3. **Raises alerts** when it finds something (prints to the screen, saves JSON).
4. **Writes incident reports** (Markdown) with summary, timeline, and what to do next.
5. **Maps** each finding to **MITRE ATT&CK** so you can say “this matches technique X.”

Everything is **rule-based** (no machine learning). You run it with:

```bash
python main.py
```

---

## High-Level Flow

```
┌─────────────┐     ┌─────────────┐     ┌──────────────────┐     ┌─────────────┐
│  Log files  │ ──► │  Parser     │ ──► │  Detection      │ ──► │  Alerts &   │
│  (logs/)    │     │  (utils/)   │     │  (main.py)      │     │  Reports    │
└─────────────┘     └─────────────┘     └──────────────────┘     └─────────────┘
                           │                      │
                           ▼                      ▼
                    ┌─────────────┐        ┌─────────────┐
                    │  Rules      │        │  MITRE      │
                    │  (rules/)   │        │  (mitre/)   │
                    └─────────────┘        └─────────────┘
```

1. **Logs** are read from the `logs/` folder.
2. **Parser** turns raw lines into structured events (failed logins, PowerShell commands).
3. **Rules** (in `rules/`) define what to look for (thresholds, keywords, etc.).
4. **Detection** in `main.py` runs the rules and produces alerts.
5. **MITRE** (in `mitre/`) supplies technique names and descriptions for alerts and reports.
6. **Alerts** are printed, saved as JSON in `alerts/`, and **reports** are written in `reports/`.

---

## Which File Stores What?

### Input: Logs

| Folder / File | What it stores |
|---------------|----------------|
| **`logs/windows_security.log`** | Windows-style events: failed logins (EventID=4625) and process executions (Process=… CommandLine=…). |
| **`logs/linux_auth.log`** | Linux-style failed SSH/password lines (“Failed password for user X from IP”). |

### Configuration: Rules

| File | What it stores |
|------|----------------|
| **`rules/brute_force.json`** | Brute-force rule: “Alert if the same IP has **5 or more** failed logins within **300 seconds**.” Also points to MITRE **T1110**. |
| **`rules/suspicious_powershell.json`** | PowerShell rule: “Alert if process is **powershell.exe** and the command line contains any of: **-enc**, **ExecutionPolicy Bypass**, **IEX**, **DownloadString**.” Points to MITRE **T1059.001**. |

### MITRE ATT&CK Mapping

| File | What it stores |
|------|----------------|
| **`mitre/mitre_mapping.json`** | Short descriptions for each technique used in the project: **T1110** (Brute Force) and **T1059.001** (PowerShell). Used to fill in “MITRE ATT&CK” in alerts and reports. |

### Code

| File | What it does |
|------|--------------|
| **`utils/log_parser.py`** | Parses log lines: Windows failed logins, Linux failed logins, and Windows Process/CommandLine (PowerShell) lines. Exposes `parse_all_logs()` for login events and `get_powershell_events()` for PowerShell. |
| **`main.py`** | Loads rules and MITRE mapping, runs both detections, prints alerts, saves alert JSON, and generates incident reports. |

### Output (Generated When You Run)

| Folder / File | What it stores |
|---------------|----------------|
| **`alerts/*.json`** | One JSON file per alert. Contains alert type, source IP (brute-force) or process/command (PowerShell), timestamps, severity, and MITRE technique ID. |
| **`reports/*.md`** | One Markdown incident report per alert. Includes summary, timeline or command, IOCs, MITRE mapping, impact, and remediation steps. |

---

## Flow in a Bit More Detail

### 1. Startup (`main.py`)

- Creates `alerts/` and `reports/` if they don’t exist.
- Loads **brute_force** and **suspicious_powershell** rules from `rules/`.
- Loads **MITRE** mapping from `mitre/mitre_mapping.json`.

### 2. Parsing

- **Failed logins:** `parse_all_logs(logs_dir)` reads `windows_security.log` and `linux_auth.log`, keeps only lines that look like failed logins (EventID=4625 or “Failed password”), and returns a list of events (timestamp, user, IP, source).
- **PowerShell:** `get_powershell_events(logs_dir)` reads `windows_security.log`, keeps only lines with `Process=... CommandLine=...`, and returns events (timestamp, process_name, command_line).

### 3. Detection

- **Brute-force:** For each IP, count failed logins in a sliding 300-second window. If count ≥ 5 in any window, merge overlapping windows and create **one alert per incident** (no duplicate alerts for the same IP in the same period).
- **PowerShell:** For each Process/CommandLine event, if the process is `powershell.exe` and the command line contains any of the rule keywords, create **one alert** for that event.

### 4. Output

- Each alert is **printed** to the terminal (with MITRE technique name from the mapping).
- Each alert is **saved** as a JSON file in `alerts/`.
- For each alert, a **report** is written in `reports/` (brute-force: by IP; PowerShell: `incident_report_powershell_N.md`). The report content depends on alert type (login timeline vs. PowerShell command and “why this is suspicious”).

---

## MITRE ATT&CK Used Here

The project uses **two** MITRE ATT&CK techniques. Both are defined in **`mitre/mitre_mapping.json`** and are attached to every relevant alert and report.

| ID | Name | Tactic | When it’s used |
|----|------|--------|-----------------|
| **T1110** | Brute Force | Credential Access | Every **brute-force login** alert (many failed logins from one IP in a short time). |
| **T1059.001** | Command and Scripting Interpreter: PowerShell | Execution | Every **suspicious PowerShell** alert (powershell.exe with -enc, Bypass, IEX, or DownloadString in the command line). |

So:

- **Brute-force** → “This looks like **T1110 – Brute Force** (Credential Access).”
- **Suspicious PowerShell** → “This looks like **T1059.001 – PowerShell** (Execution).”

The same IDs and names appear in:

- Terminal alert output  
- Alert JSON (`mitre_technique_id`)  
- Incident reports (MITRE section)

---

## Quick Reference: Where to Look for What

- **Change brute-force sensitivity** → `rules/brute_force.json` (threshold, time_window_seconds).
- **Change PowerShell keywords** → `rules/suspicious_powershell.json` (suspicious_keywords).
- **Add or edit MITRE text** → `mitre/mitre_mapping.json`.
- **Add sample data** → `logs/windows_security.log` and `logs/linux_auth.log`.
- **See the full pipeline** → `main.py` (and `utils/log_parser.py` for parsing).

That’s the project in a nutshell: **logs → parse → rules + MITRE → detect → alerts and reports.**
