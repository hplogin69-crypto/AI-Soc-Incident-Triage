# Scenario: Normal Student Browsing (`--normal`)

- **Attack Description:** Legitimate student visitor traffic from `192.168.1.105` (`GET /`, `GET /courses`, `GET /courses?q=Cybersecurity`, `POST /apply`).
- **Detection Rule:** No threat patterns match; `log_analyzer.py` emits `0` flagged events.
- **MITRE ATT&CK Technique IDs:** None.
- **Triage Steps:** Verify in Live Threat Monitor (`/live-monitor`) that legitimate requests appear in `Live Telemetry` with `Allowed` status and `0` false alerts.
- **Response Playbook:** None required.
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `0`
  - Time to detect (`GET /api/flagged`): min `7.48 ms`, median `7.76 ms`, max `20.61 ms`
  - Offline fallback triage: min `2.95 ms`, median `3.12 ms`, max `3.45 ms`
