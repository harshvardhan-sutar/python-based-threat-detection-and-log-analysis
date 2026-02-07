"""
Log Parser Module - ThreatDetectionEngine
Parses Windows and Linux-style security/auth logs using regex.
Returns normalized event records for downstream detection logic.
"""

import re
from datetime import datetime
from typing import List, Dict, Optional, Tuple


# Windows: YYYY-MM-DD HH:MM:SS EventID=4625 User=admin IP=192.168.1.10
WINDOWS_FAILED_LOGON_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+EventID=4625\s+User=(\S+)\s+IP=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$"
)

# Linux: YYYY-MM-DD HH:MM:SS Failed password for user root from 192.168.1.20
LINUX_FAILED_PASSWORD_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+Failed password for user (\S+) from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$"
)

# Windows process execution: YYYY-MM-DD HH:MM:SS Process=name CommandLine=...
# Used for PowerShell / process logs (suspicious execution detection).
WINDOWS_PROCESS_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+Process=(\S+)\s+CommandLine=(.*)$"
)

# Common datetime format for parsing
DATETIME_FMT = "%Y-%m-%d %H:%M:%S"


def parse_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse timestamp string to datetime object."""
    try:
        return datetime.strptime(ts_str.strip(), DATETIME_FMT)
    except ValueError:
        return None


def parse_windows_line(line: str) -> Optional[Dict]:
    """
    Parse a single Windows security log line (failed logon EventID 4625).
    Returns dict with timestamp, user, ip, source; or None if no match.
    Does not match PowerShell/process lines; use parse_windows_process_line for those.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    match = WINDOWS_FAILED_LOGON_PATTERN.match(line)
    if not match:
        return None
    ts_str, user, ip = match.groups()
    ts = parse_timestamp(ts_str)
    if ts is None:
        return None
    return {
        "timestamp": ts,
        "user": user,
        "ip": ip,
        "source": "windows",
        "raw": line,
    }


def parse_windows_process_line(line: str) -> Optional[Dict]:
    """
    Parse a Windows process/command log line (Process=... CommandLine=...).
    Used for PowerShell execution detection. Returns dict with timestamp,
    process_name, command_line, source; or None if no match.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    match = WINDOWS_PROCESS_PATTERN.match(line)
    if not match:
        return None
    ts_str, process_name, command_line = match.groups()
    ts = parse_timestamp(ts_str)
    if ts is None:
        return None
    return {
        "timestamp": ts,
        "process_name": process_name,
        "command_line": command_line.strip(),
        "source": "windows",
        "raw": line,
    }


def parse_linux_line(line: str) -> Optional[Dict]:
    """
    Parse a single Linux auth log line (Failed password).
    Returns dict with timestamp, user, ip, source; or None if no match.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    match = LINUX_FAILED_PASSWORD_PATTERN.match(line)
    if not match:
        return None
    ts_str, user, ip = match.groups()
    ts = parse_timestamp(ts_str)
    if ts is None:
        return None
    return {
        "timestamp": ts,
        "user": user,
        "ip": ip,
        "source": "linux",
        "raw": line,
    }


def parse_line(line: str, log_type: str) -> Optional[Dict]:
    """
    Parse a log line based on log type.
    log_type: 'windows' | 'linux'
    """
    if log_type == "windows":
        return parse_windows_line(line)
    if log_type == "linux":
        return parse_linux_line(line)
    return None


def parse_log_file(filepath: str, log_type: str) -> List[Dict]:
    """
    Read a log file and return list of parsed failed-login events.
    log_type: 'windows' | 'linux'
    """
    events = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                evt = parse_line(line, log_type)
                if evt:
                    events.append(evt)
    except OSError:
        pass
    return events


def parse_all_logs(log_dir: str) -> List[Dict]:
    """
    Parse all known log files in log_dir (windows_security.log, linux_auth.log).
    Returns combined list of failed-login events only, sorted by timestamp.
    Does not include PowerShell/process events; use get_powershell_events() for those.
    """
    import os
    events = []
    windows_log = os.path.join(log_dir, "windows_security.log")
    linux_log = os.path.join(log_dir, "linux_auth.log")
    if os.path.isfile(windows_log):
        events.extend(parse_log_file(windows_log, "windows"))
    if os.path.isfile(linux_log):
        events.extend(parse_log_file(linux_log, "linux"))
    events.sort(key=lambda e: e["timestamp"])
    return events


def get_powershell_events(log_dir: str) -> List[Dict]:
    """
    Parse windows_security.log for Process=... CommandLine=... lines only.
    Returns list of events with process_name and command_line (for suspicious
    PowerShell / living-off-the-land detection). Does not affect brute-force logs.
    """
    import os
    events = []
    windows_log = os.path.join(log_dir, "windows_security.log")
    if not os.path.isfile(windows_log):
        return events
    try:
        with open(windows_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                evt = parse_windows_process_line(line)
                if evt:
                    events.append(evt)
    except OSError:
        pass
    events.sort(key=lambda e: e["timestamp"])
    return events
