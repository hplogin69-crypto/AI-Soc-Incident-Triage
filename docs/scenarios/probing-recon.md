# Scenario: Unauthorized Probing & Recon (`--probe`)

- **Attack Description:** Automated directory/resource enumeration from `198.51.100.199` against `/admin`, `/.env`, `/wp-admin`, `/config`, `/.git`, and `/phpmyadmin`.
- **Detection Rule:** `HTTP 403` or `404` responses on any path in `SENSITIVE_PROBE_PATHS` (`log_analyzer.py`).
- **MITRE ATT&CK Technique IDs:** `T1595` (Active Scanning).
- **Triage Steps:** Review `Unauthorized Probing / Recon` events on `/live-monitor`, check `198.51.100.199` on `/osint`, and quarantine IP if scanning persists.
- **Response Playbook:** `recon` (`T1595`) on `/playbooks`.
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `5` (Note: `app.test_client()` in `benchmark.py` received `403`/`404` on 5 of the 6 paths or matched `SENSITIVE_PROBE_PATHS`; see `docs/metrics/results.csv`).
  - Time to detect: min `8.10 ms`, median `8.85 ms`, max `9.81 ms`
  - Offline triage: min `2.50 ms`, median `3.14 ms`, max `3.39 ms`
  - Gemini triage: min `10052.43 ms`, median `14313.48 ms`, max `28883.91 ms`
  - Block execution: min `8.07 ms`, median `8.26 ms`, max `8.78 ms`
  - Case closure: min `11.85 ms`, median `12.88 ms`, max `13.22 ms`
