#!/usr/bin/env python3
"""
Python-Based Threat Detection & Log Analysis Engine (Mini SIEM)
==============================================================
Simulates SOC log analysis and threat detection:
- Parses Windows & Linux security/auth logs
- Applies rule-based brute-force detection
- Generates alerts and incident reports with MITRE ATT&CK mapping.

Run: python main.py
"""

import json
import os
from collections import defaultdict
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple

# Import our log parser (standard library only)
from utils.log_parser import parse_all_logs, get_powershell_events

# -----------------------------------------------------------------------------
# Paths (relative to script directory)
# -----------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(SCRIPT_DIR, "logs")
RULES_DIR = os.path.join(SCRIPT_DIR, "rules")
MITRE_DIR = os.path.join(SCRIPT_DIR, "mitre")
ALERTS_DIR = os.path.join(SCRIPT_DIR, "alerts")
REPORTS_DIR = os.path.join(SCRIPT_DIR, "reports")


def ensure_dirs() -> None:
    """Create alerts and reports directories if they do not exist."""
    os.makedirs(ALERTS_DIR, exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)


def load_json(path: str) -> Dict:
    """Load a JSON file; return empty dict on error."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def load_rule(rule_name: str) -> Dict:
    """Load detection rule by name (e.g. brute_force -> rules/brute_force.json)."""
    path = os.path.join(RULES_DIR, f"{rule_name}.json")
    return load_json(path)


def load_mitre_mapping() -> Dict:
    """Load MITRE ATT&CK technique mapping."""
    path = os.path.join(MITRE_DIR, "mitre_mapping.json")
    return load_json(path)


# -----------------------------------------------------------------------------
# Brute-force detection logic
# -----------------------------------------------------------------------------

def events_by_ip(events: List[Dict]) -> Dict[str, List[Dict]]:
    """Group parsed failed-login events by source IP."""
    by_ip = defaultdict(list)
    for evt in events:
        by_ip[evt["ip"]].append(evt)
    for ip in by_ip:
        by_ip[ip].sort(key=lambda e: e["timestamp"])
    return dict(by_ip)


def merge_overlapping_intervals(intervals: List[Tuple[datetime, datetime]]) -> List[Tuple[datetime, datetime]]:
    """Merge overlapping (start, end) intervals into non-overlapping list."""
    if not intervals:
        return []
    sorted_intervals = sorted(intervals, key=lambda x: x[0])
    merged = [sorted_intervals[0]]
    for start, end in sorted_intervals[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def find_brute_force_windows(
    ip_events: List[Dict],
    threshold: int,
    time_window_seconds: int,
) -> List[Tuple[datetime, datetime, List[Dict]]]:
    """
    For one IP's sorted events, find time windows where failed attempts >= threshold.
    Returns list of (window_start, window_end, events_in_window).
    Overlapping such windows are merged so we get one incident per contiguous period.
    """
    if len(ip_events) < threshold:
        return []
    delta = timedelta(seconds=time_window_seconds)
    hot_intervals = []
    for i in range(len(ip_events)):
        window_end = ip_events[i]["timestamp"]
        window_start = window_end - delta
        # Count events in [window_start, window_end]
        in_window = [e for e in ip_events if window_start <= e["timestamp"] <= window_end]
        if len(in_window) >= threshold:
            hot_intervals.append((window_start, window_end))
    merged = merge_overlapping_intervals(hot_intervals)
    result = []
    for start, end in merged:
        events_in = [e for e in ip_events if start <= e["timestamp"] <= end]
        result.append((start, end, events_in))
    return result


def run_brute_force_detection(
    events: List[Dict],
    rule: Dict,
) -> List[Dict]:
    """
    Run brute-force detection: one alert per (IP, incident window).
    Avoids duplicate alerts for the same IP in the same time range by
    merging overlapping threshold-exceeding windows per IP.
    """
    threshold = rule.get("threshold", 5)
    time_window_seconds = rule.get("time_window_seconds", 300)
    mitre_id = rule.get("mitre_technique_id", "T1110")
    rule_name = rule.get("rule_name", "Brute Force Login Detection")

    by_ip = events_by_ip(events)
    alerts = []
    for ip, ip_events in by_ip.items():
        windows = find_brute_force_windows(ip_events, threshold, time_window_seconds)
        for window_start, window_end, events_in_window in windows:
            # Collect unique users targeted in this window
            users = list({e["user"] for e in events_in_window})
            alert = {
                "alert_type": rule_name,
                "source_ip": ip,
                "failed_attempts": len(events_in_window),
                "time_window_start": window_start.strftime("%Y-%m-%d %H:%M:%S"),
                "time_window_end": window_end.strftime("%Y-%m-%d %H:%M:%S"),
                "time_detected": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "mitre_technique_id": mitre_id,
                "targeted_users": users,
                "events": [
                    {
                        "timestamp": e["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                        "user": e["user"],
                        "source": e["source"],
                    }
                    for e in events_in_window
                ],
            }
            alerts.append(alert)
    return alerts


# -----------------------------------------------------------------------------
# Suspicious PowerShell detection (Living-off-the-Land)
# -----------------------------------------------------------------------------

def run_powershell_detection(ps_events: List[Dict], rule: Dict) -> List[Dict]:
    """
    Rule-based detection: alert when process is powershell.exe and command line
    contains any suspicious keyword (e.g. -enc, ExecutionPolicy Bypass, IEX, DownloadString).
    One alert per matching event; no time windows or counters.
    """
    process_name_expected = rule.get("process_name", "powershell.exe").lower()
    keywords = rule.get("suspicious_keywords", [])
    if not keywords:
        return []
    mitre_id = rule.get("mitre_technique_id", "T1059.001")
    rule_name = rule.get("rule_name", "Suspicious PowerShell Execution")
    severity = rule.get("severity", "High")

    alerts = []
    for evt in ps_events:
        proc = (evt.get("process_name") or "").lower()
        if proc != process_name_expected:
            continue
        cmd = (evt.get("command_line") or "")
        # Security logic: any keyword in command line triggers alert (case-insensitive)
        if any(kw.lower() in cmd.lower() for kw in keywords):
            alert = {
                "alert_type": rule_name,
                "process_name": evt["process_name"],
                "command_line": cmd,
                "severity": severity,
                "time_detected": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "event_timestamp": evt["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "mitre_technique_id": mitre_id,
            }
            alerts.append(alert)
    return alerts


# -----------------------------------------------------------------------------
# Alert output: terminal + JSON file
# -----------------------------------------------------------------------------

def print_alert(alert: Dict, mitre_info: Dict) -> None:
    """Print a single alert to the terminal. Handles brute-force and PowerShell alert types."""
    mid = alert.get("mitre_technique_id", "")
    mt = mitre_info.get(mid, {})
    technique_name = mt.get("technique_name", "N/A")
    tactic = mt.get("tactic", "N/A")
    print("-" * 60)
    print(f"  ALERT: {alert.get('alert_type', 'N/A')}")
    # Brute-force alerts have source_ip; PowerShell alerts have process_name and command_line
    if "source_ip" in alert:
        print(f"  Source IP: {alert.get('source_ip', 'N/A')}")
        print(f"  Failed attempts: {alert.get('failed_attempts', 0)}")
        print(f"  Time window: {alert.get('time_window_start')} -> {alert.get('time_window_end')}")
        print(f"  Targeted users: {', '.join(alert.get('targeted_users', []))}")
    else:
        print(f"  Process: {alert.get('process_name', 'N/A')}")
        print(f"  Command: {alert.get('command_line', 'N/A')[:80]}{'...' if len(alert.get('command_line', '')) > 80 else ''}")
        print(f"  Severity: {alert.get('severity', 'N/A')}")
        print(f"  Event time: {alert.get('event_timestamp', 'N/A')}")
    print(f"  MITRE ATT&CK: {mid} - {technique_name} ({tactic})")
    print(f"  Detected at: {alert.get('time_detected')}")
    print("-" * 60)


def save_alert_json(alert: Dict, index: int) -> str:
    """Save alert as JSON in alerts/; return path."""
    fname = f"alert_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{index}.json"
    path = os.path.join(ALERTS_DIR, fname)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(alert, f, indent=2)
    return path


# -----------------------------------------------------------------------------
# Incident report generation
# -----------------------------------------------------------------------------

def write_incident_report(alert: Dict, mitre_info: Dict, report_path: str) -> None:
    """
    Generate a professional, readable incident report (markdown) for one alert.
    Supports brute-force and suspicious PowerShell alert types.
    """
    mid = alert.get("mitre_technique_id", "")
    mt = mitre_info.get(mid, {})
    technique_name = mt.get("technique_name", "N/A")
    tactic = mt.get("tactic", "N/A")
    description = mt.get("description", "N/A")

    lines = [
        "# Security Incident Report",
        "",
        f"**Generated:** {alert.get('time_detected')}",
        "",
        "---",
        "",
        "## 1. Incident Summary",
        "",
    ]
    # Branch on alert type: PowerShell has command_line; brute-force has source_ip
    if "command_line" in alert:
        cmd = alert.get("command_line", "")
        lines.append(
            f"A **suspicious PowerShell execution** was detected (process: **{alert.get('process_name')}**). "
            f"The command line contained indicators commonly abused in living-off-the-land attacks (e.g. encoded execution, "
            "policy bypass, or remote script download). This may indicate attempted execution of malicious code without dropping files."
        )
        lines.extend([
            "",
            "---",
            "",
            "## 2. Observed PowerShell Command",
            "",
            "```",
            cmd[:2000] + ("..." if len(cmd) > 2000 else ""),
            "```",
            "",
            "---",
            "",
            "## 3. Why This Behavior Is Suspicious",
            "",
            "- Use of **-enc** or **ExecutionPolicy Bypass** is often used to run hidden or unsigned scripts.",
            "- **IEX** (Invoke-Expression) and **DownloadString** are frequently used to run payloads directly from the internet without writing files to disk.",
            "- Legitimate administrative use of these options is possible; correlation with other alerts and asset context is recommended.",
            "",
            "---",
            "",
            "## 4. MITRE ATT&CK Mapping",
            "",
            f"- **Technique ID:** {mid}",
            f"- **Technique Name:** {technique_name}",
            f"- **Tactic:** {tactic}",
            f"- **Description:** {description}",
            "",
            "---",
            "",
            "## 5. Impact Assessment",
            "",
            f"- **Severity:** {alert.get('severity', 'High')}",
            "- **Risk:** Execution of arbitrary code, possible malware deployment or credential theft.",
            "- **Scope:** Host where PowerShell was executed; check for follow-on activity (new processes, network connections).",
            "",
            "---",
            "",
            "## 6. Remediation Recommendations",
            "",
            "1. **Immediate:** Isolate the affected host if lateral movement or data exfiltration is suspected.",
            "2. **Investigation:** Identify the user/session that ran the command and whether it was scripted or interactive.",
            "3. **Hardening:** Restrict PowerShell usage via application control or constrained language mode where appropriate.",
            "4. **Monitoring:** Enable script block logging and retain process creation logs (e.g. Sysmon) for PowerShell.",
            "5. **Review:** Search for other occurrences of the same command or similar patterns on the network.",
            "",
        ])
    else:
        lines.append(
            f"A potential **brute-force login attack** was detected from source IP **{alert.get('source_ip')}**. "
            f"The source attempted **{alert.get('failed_attempts')}** failed logins within a short time window, "
            f"targeting user account(s): **{', '.join(alert.get('targeted_users', []))}**. "
            "This behavior is consistent with automated credential guessing and poses a risk of account compromise."
        )
        lines.extend([
            "",
            "---",
            "",
            "## 2. Timeline of Events",
            "",
        ])
        for evt in alert.get("events", [])[:30]:
            lines.append(f"- **{evt['timestamp']}** — Failed login for user `{evt['user']}` (source: {evt['source']})")
        if len(alert.get("events", [])) > 30:
            lines.append(f"- _... and {len(alert['events']) - 30} more events_")
        lines.extend([
            "",
            "---",
            "",
            "## 3. Indicators of Compromise (IOCs)",
            "",
            "| Type | Value |",
            "|------|--------|",
            f"| Source IP | {alert.get('source_ip')} |",
        ])
        for u in alert.get("targeted_users", []):
            lines.append(f"| Targeted user | {u} |")
        lines.extend([
            "",
            "---",
            "",
            "## 4. MITRE ATT&CK Mapping",
            "",
            f"- **Technique ID:** {mid}",
            f"- **Technique Name:** {technique_name}",
            f"- **Tactic:** {tactic}",
            f"- **Description:** {description}",
            "",
            "---",
            "",
            "## 5. Impact Assessment",
            "",
            "- **Severity:** High",
            "- **Risk:** Unauthorized access to user accounts if credentials are weak or leaked.",
            "- **Scope:** Login interfaces (Windows/Linux) accessible from the source IP.",
            "",
            "---",
            "",
            "## 6. Remediation Recommendations",
            "",
            "1. **Immediate:** Block the source IP at the firewall or WAF until investigation is complete.",
            "2. **Short-term:** Ensure targeted accounts have strong passwords and consider enabling MFA.",
            "3. **Operational:** Enable rate limiting or account lockout for failed login attempts.",
            "4. **Monitoring:** Retain and monitor auth logs for this IP and similar patterns.",
            "5. **Review:** Check whether any successful logins occurred from this IP before or after the window.",
            "",
        ])
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main() -> None:
    """Entry point: parse logs, detect threats, generate alerts and reports."""
    ensure_dirs()

    print("=" * 60)
    print("  Python-Based Threat Detection & Log Analysis Engine")
    print("  (Mini SIEM)")
    print("=" * 60)
    print()

    # Load rules and MITRE mapping
    rule_bf = load_rule("brute_force")
    if not rule_bf:
        print("ERROR: Could not load rules/brute_force.json")
        return
    rule_ps = load_rule("suspicious_powershell")
    mitre = load_mitre_mapping()
    if not mitre:
        print("WARNING: MITRE mapping not found; alerts will show N/A for technique names.")
    print("Loaded rules: Brute Force Detection, Suspicious PowerShell")
    print()

    # Parse logs: failed-login events (brute-force) and PowerShell process events
    events = parse_all_logs(LOGS_DIR)
    ps_events = get_powershell_events(LOGS_DIR)
    print(f"Parsed {len(events)} failed-login events, {len(ps_events)} PowerShell/process events.")
    print()

    # Run both detections
    alerts_bf = run_brute_force_detection(events, rule_bf)
    alerts_ps = run_powershell_detection(ps_events, rule_ps) if rule_ps else []
    all_alerts = alerts_bf + alerts_ps
    print(f"Detection complete: {len(alerts_bf)} brute-force incident(s), {len(alerts_ps)} suspicious PowerShell execution(s).")
    print()

    if not all_alerts:
        print("No threats detected. Exiting.")
        return

    # Output each alert: terminal + JSON + report
    for i, alert in enumerate(all_alerts):
        print_alert(alert, mitre)
        path = save_alert_json(alert, i + 1)
        print(f"  Alert saved to: {path}")
        if "command_line" in alert:
            report_fname = f"incident_report_powershell_{i + 1}.md"
        else:
            report_fname = f"incident_report_{alert.get('source_ip', 'unknown').replace('.', '_')}_{i + 1}.md"
        report_path = os.path.join(REPORTS_DIR, report_fname)
        write_incident_report(alert, mitre, report_path)
        print(f"  Report saved to: {report_path}")
        print()

    print("=" * 60)
    print("  Summary")
    print("=" * 60)
    print(f"  Total alerts: {len(all_alerts)}")
    print(f"  Alerts directory: {ALERTS_DIR}")
    print(f"  Reports directory: {REPORTS_DIR}")
    print()
    print("  What happened:")
    print("  - Logs were parsed for failed logins (Windows 4625, Linux 'Failed password') and for PowerShell/process lines.")
    print("  - Brute-force: alerts when failed attempts exceeded threshold within the time window per IP.")
    print("  - PowerShell: alerts when powershell.exe command line contained suspicious keywords (-enc, Bypass, IEX, DownloadString).")
    print("  - Each alert was saved as JSON and an incident report was generated with MITRE mapping.")
    print()


if __name__ == "__main__":
    main()
