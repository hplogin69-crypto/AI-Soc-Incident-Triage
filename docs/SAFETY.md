# Safety & Human-in-the-Loop Controls

## 1. Human-Approved IP Blocking
- AI triage (`ai_triage.py`) and incident correlation (`incidents.py`) **never** execute automated IP blocks.
- Quarantine requires an authenticated analyst to click **Approve block** (`/triage`) or **Quarantine IP** (`/incidents`), triggering a CSRF-protected `POST /console-api/blocklist` -> `POST /api/blocklist` (`X-API-Key`).

## 2. Guards Preventing Wrong-IP Blocking
- **Syntax Validation (`blocklist.validate_target_ip`):** Rejects empty strings, malformed IPs, hostnames, and CIDR ranges using `ipaddress.ip_address`.
- **Self-Lockout Protection:** Explicitly refuses `127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, and any `is_loopback` or `is_unspecified` address.
- **Duplicate Prevention:** Returns `409 Conflict` if an IP is already in `logs/blocked_ips.json`.
- **Authentication & CSRF:** Console mutations require a valid `express-session` cookie (`httpOnly`, `sameSite=strict`) and `csrf-csrf` token.
- **Atomic Persistence:** `logs/blocked_ips.json` and `logs/incidents.json` use temp-file + `os.fsync` + `os.replace` with `threading.Lock` serialization.

## 3. When AI Triage Is Unavailable
- If `GEMINI_API_KEY` is missing, a placeholder, rate-limited, or fails, `ai_triage.py` switches automatically to `generate_fallback_triage_report()`, producing a deterministic Executive Summary and 4-section RCA from the exact same flagged event counts without leaking raw exception strings.
