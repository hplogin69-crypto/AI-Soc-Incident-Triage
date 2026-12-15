# Known Limitations & Gaps

## 1. Unsupported Attack Scenarios
- **SSH Brute Force:** The lab monitors HTTP traffic on `app.py` (`127.0.0.1:5000`); it does not ingest `sshd` or port 22 logs.
- **Port Scanning:** No packet-level or TCP SYN scan telemetry is collected; only HTTP endpoint probing (`T1595`) is detected.
- **Malicious Downloads / Malware:** No file-hash scanner or download payload inspection is implemented.
- **Post-Login Persistence:** `Possible Account Compromise` (`T1078`) is detected when a successful `/login` follows `>= 3` failed logins within 10 minutes, but post-compromise persistence actions are not simulated or detected.

## 2. AI Triage Limitations
- Gemini receives up to 200 flagged telemetry records (raw attacker-controlled URLs and payloads) when `GEMINI_API_KEY` is set.
- LLM output is non-deterministic and can vary in wording or latency (`10 s` to `119 s` in lab benchmarks); analysts must verify findings against raw `Flagged Events`.

## 3. Architectural & Lab Constraints
- **Localhost Only:** All services bind strictly to `127.0.0.1` and use file-backed JSON/JSONL stores (`logs/`), not a multi-node database.
- **`X-Forwarded-For` Trust:** `app.py` trusts `X-Forwarded-For` solely for local `attack_simulator.py` testing.
- **Optional Live GeoIP:** `OSINT_ENABLE_LIVE_LOOKUP` is OFF by default; when enabled, `ip-api.com` uses unencrypted HTTP and is rate-limited (45 req/min).
