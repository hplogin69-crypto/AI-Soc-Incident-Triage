# Scenario: Brute Force & Possible Account Compromise (`--bruteforce`)

- **Attack Description:** 5 rapid failed `POST /login` attempts (`HTTP 401`) followed by 1 successful `POST /login` (`password123`) from `198.51.100.42`.
- **Detection Rule:** `BRUTE_FORCE_THRESHOLD = 3` failed logins per IP within `COMPROMISE_WINDOW_MINUTES = 10` flags `Brute Force Attack`; subsequent `HTTP 200`/`302` login within 10 minutes flags `Possible Account Compromise`.
- **MITRE ATT&CK Technique IDs:** `T1110` (Brute Force), `T1078` (Valid Accounts).
- **Triage Steps:** Inspect `Flagged Events` on `/live-monitor`, verify `Event Timeline` on `/incidents`, run AI Triage on `/triage`, and approve IP quarantine.
- **Response Playbook:** `account-compromise` (`T1078 / T1110`) or `bruteforce` (`T1110`) on `/playbooks` (rotate credentials, quarantine IP, export PDF & handover).
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `6` (5 `Brute Force Attack` + 1 `Possible Account Compromise`)
  - Time to detect: min `8.16 ms`, median `8.99 ms`, max `9.80 ms`
  - Offline triage: min `2.92 ms`, median `3.07 ms`, max `3.31 ms`
  - Gemini triage: min `10036.27 ms`, median `17031.97 ms`, max `28286.26 ms`
  - Block execution: min `6.02 ms`, median `6.99 ms`, max `7.31 ms`
  - Case closure: min `11.36 ms`, median `12.07 ms`, max `12.99 ms`
