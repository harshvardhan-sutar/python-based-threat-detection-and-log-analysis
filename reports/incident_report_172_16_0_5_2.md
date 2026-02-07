# Security Incident Report

**Generated:** 2026-02-07 17:15:00

---

## 1. Incident Summary

A potential **brute-force login attack** was detected from source IP **172.16.0.5**. The source attempted **20** failed logins within a short time window, targeting user account(s): **ubuntu**. This behavior is consistent with automated credential guessing and poses a risk of account compromise.

---

## 2. Timeline of Events

- **2025-02-07 08:00:22** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:24** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:26** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:28** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:30** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:32** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:34** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:36** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:38** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:40** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:42** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:44** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:46** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:48** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:50** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:52** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:54** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:56** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:00:58** — Failed login for user `ubuntu` (source: linux)
- **2025-02-07 08:01:00** — Failed login for user `ubuntu` (source: linux)

---

## 3. Indicators of Compromise (IOCs)

| Type | Value |
|------|--------|
| Source IP | 172.16.0.5 |
| Targeted user | ubuntu |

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
