# Scenario: Benign Look-Alike Traffic (`--benign`)

- **Attack Description:** Edge-case legitimate traffic from `192.168.1.110` resembling attack syntax (`GET /courses?q=O'Reilly`, a single mistyped `POST /login`, and hyphenated name `Mary-Jane Watson` on `POST /apply`).
- **Detection Rule:** Apostrophe in `O'Reilly` does not match `SQLI_PATTERNS`; single `401` login is below `BRUTE_FORCE_THRESHOLD = 3`; hyphenated name does not match SQLi/XSS rules.
- **MITRE ATT&CK Technique IDs:** None.
- **Triage Steps:** Confirm `0` false positives in `Flagged Events` on `/live-monitor`.
- **Response Playbook:** None required.
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `0`
  - Time to detect (`GET /api/flagged`): min `7.75 ms`, median `8.45 ms`, max `10.56 ms`
  - Offline fallback triage: min `2.72 ms`, median `3.02 ms`, max `3.22 ms`
