# Scenario: Cross-Site Scripting (`--xss`)

- **Attack Description:** 4 XSS payloads submitted to `POST /apply` from `192.0.2.77`, including `<script>`, `<img onerror=...>`, HTML comment wrapper `<!-- ... --><script>`, and `javascript:` SVG polyglot.
- **Detection Rule:** `XSS_PATTERNS` in `log_analyzer.py` (10 case-insensitive regexes); HTML comment wrapper is disambiguated from SQL `--` so it flags strictly as XSS.
- **MITRE ATT&CK Technique IDs:** `T1190` (Exploit Public-Facing Application).
- **Triage Steps:** Filter `/live-monitor` for `Cross-Site Scripting (XSS)`, verify payloads render escaped in console views, run AI Triage, and quarantine source IP.
- **Response Playbook:** `xss` (`T1190`) on `/playbooks` (verify Jinja2 auto-escaping, strict CSP `script-src 'self'`, and EJS `<%= %>` / `textContent` rendering).
- **Measured Results (Lab-Simulated, `N = 5`):**
  - Flagged events: `4` (`Cross-Site Scripting (XSS)`)
  - Time to detect: min `10.16 ms`, median `10.37 ms`, max `11.37 ms`
  - Offline triage: min `3.02 ms`, median `3.29 ms`, max `4.38 ms`
  - Gemini triage: min `13033.65 ms`, median `18405.41 ms`, max `44086.71 ms`
  - Block execution: min `6.66 ms`, median `7.56 ms`, max `8.56 ms`
  - Case closure: min `11.87 ms`, median `13.35 ms`, max `14.12 ms`
