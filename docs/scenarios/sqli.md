# Scenario: SQL Injection (`--sqli`)

- **Attack Description:** 3 SQLi probes from `203.0.113.88` targeting `/courses?q=` (`' OR 1=1 --`, `UNION SELECT`) and `/apply` (`'; DROP TABLE applicants; --`).
- **Detection Rule:** `SQLI_PATTERNS` in `log_analyzer.py` (8 case-insensitive regexes matching SQL boolean/UNION/comment/stacked-query payloads while ignoring HTML `<!--` / `-->` comments).
- **MITRE ATT&CK Technique IDs:** `T1190` (Exploit Public-Facing Application).
- **Triage Steps:** Filter `/live-monitor` by `SQL Injection (SQLi)`, inspect correlated `/incidents` timeline, run AI Triage on `/triage`, and click `Quarantine IP`.
- **Response Playbook:** `sqli` (`T1190`) on `/playbooks` (audit parameterized queries, verify `O'Reilly` benign search works, export 1-page PDF).
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `3` (`SQL Injection (SQLi)`)
  - Time to detect: min `8.22 ms`, median `9.11 ms`, max `12.61 ms`
  - Offline triage: min `2.95 ms`, median `3.25 ms`, max `4.06 ms`
  - Gemini triage: min `14264.60 ms`, median `26564.43 ms`, max `119835.41 ms`
  - Block execution: min `6.37 ms`, median `7.92 ms`, max `8.28 ms`
  - Case closure: min `11.78 ms`, median `12.68 ms`, max `13.78 ms`
