# Security Incident Report

**Generated:** 2026-02-07 17:15:00

---

## 1. Incident Summary

A potential **brute-force login attack** was detected from source IP **198.51.100.1**. The source attempted **11** failed logins within a short time window, targeting user account(s): **guest**. This behavior is consistent with automated credential guessing and poses a risk of account compromise.

---

## 2. Timeline of Events

- **2025-02-07 09:05:12** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:14** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:16** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:18** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:20** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:22** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:24** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:26** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:28** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:30** — Failed login for user `guest` (source: windows)
- **2025-02-07 09:05:32** — Failed login for user `guest` (source: windows)

---

## 3. Indicators of Compromise (IOCs)

| Type | Value |
|------|--------|
| Source IP | 198.51.100.1 |
| Targeted user | guest |

---

## 4. MITRE ATT&CK Mapping

- **Technique ID:** T1110
- **Technique Name:** Brute Force
- **Tactic:** Credential Access
- **Description:** Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.

---

## 5. Impact Assessment

- **Severity:** High
- **Risk:** Unauthorized access to user accounts if credentials are weak or leaked.
- **Scope:** Login interfaces (Windows/Linux) accessible from the source IP.

---

## 6. Remediation Recommendations

1. **Immediate:** Block the source IP at the firewall or WAF until investigation is complete.
2. **Short-term:** Ensure targeted accounts have strong passwords and consider enabling MFA.
3. **Operational:** Enable rate limiting or account lockout for failed login attempts.
4. **Monitoring:** Retain and monitor auth logs for this IP and similar patterns.
5. **Review:** Check whether any successful logins occurred from this IP before or after the window.
