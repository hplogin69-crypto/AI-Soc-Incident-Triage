# 🛡️ JECRC SOC Console — AI-Driven Incident Triage, SOAR & OSINT Lab

An educational Security Operations Center (SOC) lab built around an intentionally vulnerable **JECRC University Admission Portal** (`127.0.0.1:5000`), a localhost-only **FastAPI Security Engine** (`127.0.0.1:8000`), and an authenticated **Node.js / Express / EJS SOC Console** (`127.0.0.1:3000`).

*(Note: The legacy Streamlit dashboard snapshot remains preserved on the `streamlit-version` Git tag; the active UI runs exclusively on the Node.js SOC Console.)*

---

## 🖼️ Screenshots

### Console Home
![Overview dashboard showing portal health, critical threat posture, active defense count, and navigation cards for all SOC modules.](docs/screenshots/console-home.png)

### Live Threat Monitor
![Live SIEM telemetry workspace displaying request totals, MITRE ATT&CK attack breakdowns, distribution donut chart, and threat timeline.](docs/screenshots/live-monitor.png)

### AI Incident Triage
![Gemini AI triage workspace presenting a Critical severity badge, executive summary, and four collapsible analysis sections.](docs/screenshots/ai-triage.png)

### Incidents & SOAR
![Incident correlation console grouping attacker events into case cards with containment state, analyst notes, and expandable event timelines.](docs/screenshots/incidents.png)

### OSINT Threat Intel & 3D Globe
![OSINT Threat Intel workspace enriching simulator attacker IPs alongside a Plotly orthographic 3D threat globe centered on JECRC SOC Jaipur.](docs/screenshots/osint-globe.png)

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    Analyst["SOC Analyst Browser (127.0.0.1:3000)"] <-->|"Session Cookie + CSRF + Strict CSP"| Console["Express / EJS SOC Console (:3000)"]
    Console <-->|"Server-to-Server JSON (X-API-Key, No CORS)"| Engine["FastAPI Engine API (:8000)"]
    Engine -->|"Read Full Stream"| Logs["logs/live_server.log (JSONL)"]
    Engine <-->|"Atomic Read / Write (os.replace + Lock)"| Cases["logs/incidents.json"]
    Engine <-->|"Atomic Read / Write"| Blocklist["logs/blocked_ips.json"]
    Engine -->|"Gemini AI RCA (Optional) / Offline Fallback"| Gemini["Google Gemini API"]
    Engine -->|"Opt-in Public IPs Only (HTTP, 3s Timeout)"| GeoAPI["ip-api.com (OFF by default)"]
    Portal["JECRC Target Admission Portal (Flask :5000)"] -->|"Append Telemetry Events"| Logs
    Portal -->|"Enforce HTTP 403"| Blocklist
    Simulator["attack_simulator.py"] -->|"X-Forwarded-For Demo Traffic"| Portal
```

---

## 📦 Module List

### Backend & Target System (Python)
| Module | Role |
|---|---|
| `app.py` | Target JECRC University Admission Portal (`127.0.0.1:5000`) generating structured JSONL request telemetry and enforcing active IP blocks (`HTTP 403`). |
| `engine_api.py` | Localhost-only FastAPI engine (`127.0.0.1:8000`, `X-API-Key` protected, CORS disabled) serving telemetry, triage, PDF, blocklist, incidents, playbooks, and OSINT APIs. |
| `log_analyzer.py` | Rule-based detection engine mapping SQLi (`T1190`), XSS (`T1190`), Brute Force (`T1110`), Unauthorized Probing (`T1595`), Possible Account Compromise (`T1078`/`T1110`), and blocked attempts (`Info`). |
| `ai_triage.py` | Gemini AI Root Cause Analysis generator with strict untrusted-data framing and deterministic offline fallback report generation. |
| `report_generator.py` | 1-page executive PDF incident briefing builder using `fpdf2`. |
| `blocklist.py` | Atomic quarantine blocklist manager (`logs/blocked_ips.json`) with IP validation and loopback self-lockout protection (`127.0.0.1`, `::1`, `localhost`, `0.0.0.0`). |
| `soar_utils.py` | Shared SOAR utility helpers and atomic blocklist tests. |
| `incidents.py` | Full-log incident correlation (same IP, >10-minute session gap split, deterministic IDs, severity escalation) and single-lock atomic case persistence (`logs/incidents.json`). |
| `playbooks_catalog.py` | Immutable catalog of 5 console-specific incident response playbooks (`bruteforce`, `sqli`, `xss`, `recon`, `account-compromise`) with stale-step sanitization. |
| `osint.py` | IP validation/classification (`Loopback`, `RFC 1918`, `RFC 5737`, `Public Routable`), offline lab simulator geolocation (`simulated=true`), telemetry enrichment, and guarded optional live GeoIP lookup. |
| `attack_simulator.py` | CLI generator dispatching benign and simulated attack traffic (`--normal`, `--bruteforce`, `--sqli`, `--xss`, `--probe`, `--all`) to `127.0.0.1:5000`. |

### SOC Console Workspaces (`console/`, Node.js + Express + EJS)
| Workspace / Path | Capabilities |
|---|---|
| Home (`/`) | Security posture summary, portal health, Needs Attention triage cards, and module launchpad. |
| Live Threat Monitor (`/live-monitor`) | Real-time KPI metrics, Plotly threat charts, sortable/filterable Flagged Events table, and latest 100 telemetry records. |
| AI Incident Triage (`/triage`) | Sticky triage controls, Gemini/offline Executive Summary + collapsible detail sections, SOAR Quarantine/Unblock controls, and 1-page PDF download. |
| Incidents & SOAR (`/incidents`) | Correlated multi-stage incident cards with IST timestamps, status workflow (`New`, `Investigating`, `Contained`, `Closed`), analyst notes, `<details>` timelines, Quarantine IP, and Start Playbook launch. |
| SOC Playbooks (`/playbooks`) | 5-phase interactive response checklists synced per incident (300 ms debounced save with error revert), in-memory Practice Mode, Daily Shift Checklist, and `.txt` handover export. |
| OSINT Threat Intel (`/osint`) | IP lookup (`POST /console-api/osint/lookup`), telemetry & incident linking, `Simulated Threat Origin` badges, and a local Plotly orthographic 3D threat globe (`world_110m.json`). |

### Incident Handling Methodology
> **Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025), which supersedes Rev. 2 and aligns incident response with CSF 2.0.**

---

## ⚙️ Quick Start Guide (Windows)

### First-Time Environment Setup
1. **Python virtual environment & dependencies:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   copy .env.example .env
   ```
   Edit `.env` and set strong values for `FLASK_SECRET_KEY` and `ENGINE_API_KEY` (generate random hex keys via `python -c "import secrets; print(secrets.token_hex(32))"`). Optionally set `GEMINI_API_KEY` (without it, offline triage fallback activates automatically).

2. **Node.js SOC Console dependencies & `.env`:**
   ```powershell
   npm --prefix console install
   npm --prefix console run setup-env
   ```
   Ensure `ENGINE_API_KEY` in `console\.env` matches `.env`, and set your console analyst password hash during `setup-env`.

---

### Option A: One-Command Launcher (Recommended)

Start all three services (`127.0.0.1:5000`, `127.0.0.1:8000`, `127.0.0.1:3000`) in separate minimized windows, run health checks, and open the SOC Console in your browser:
```powershell
.\start_all.bat
# or in PowerShell:
.\start_all.ps1
```

Stop only the services spawned by the launcher cleanly (tracked by PID in `logs\soc_pids.json`):
```powershell
.\stop_all.bat
# or in PowerShell:
.\stop_all.ps1
```

---

### Option B: Manual Startup (Three Terminals)

**Terminal 1 — Target Admission Portal (`127.0.0.1:5000`):**
```powershell
.\venv\Scripts\python.exe app.py
```

**Terminal 2 — FastAPI Engine API (`127.0.0.1:8000`):**
```powershell
.\venv\Scripts\python.exe -m uvicorn engine_api:app --host 127.0.0.1 --port 8000
```

**Terminal 3 — Node.js SOC Console (`127.0.0.1:3000`):**
```powershell
npm --prefix console start
```

Open **http://127.0.0.1:3000** in your browser. Optionally generate demo attack telemetry from a fourth terminal:
```powershell
.\venv\Scripts\python.exe attack_simulator.py --all
```

---

## 🧪 Test & Security Audit Commands

```powershell
# Python unit & FastAPI integration tests
.\venv\Scripts\python.exe -m pytest -v

# Node.js Express/EJS console integration & security tests
npm --prefix console test

# Python dependency vulnerability scan
.\venv\Scripts\python.exe -m pip_audit -r requirements.txt

# Node.js dependency vulnerability scan
npm --prefix console audit
```

---

## ⚠️ Known Limitations and Security Notes

* **`X-Forwarded-For` Trusted for Demo Only:** `app.py` reads the client-supplied `X-Forwarded-For` header so `attack_simulator.py` can emulate distributed attacker IPs (`198.51.100.42`, `203.0.113.88`, `192.0.2.77`, `198.51.100.199`) from localhost. Never trust raw `X-Forwarded-For` headers in production without a sanitizing reverse proxy.
* **Intentionally Vulnerable Target Portal:** The Flask portal (`app.py`) deliberately exposes unparameterized search/form behaviors and predictable demo endpoints (`admin` / `password123`) to generate realistic SQLi, XSS, Brute Force, and Probing telemetry for SOC training.
* **No Public Hosting (Localhost Only):** Every service (`app.py`, `engine_api.py`, and the Node.js console) binds strictly to `127.0.0.1`. Do not expose these ports to a LAN, public interface, or internet tunnel.
* **Optional Live GeoIP Is HTTP and Rate-Limited:** `OSINT_ENABLE_LIVE_LOOKUP` is **OFF by default**. When enabled (`true`), only `Public Routable` IPs are sent to `http://ip-api.com/json/{ip}` (never private, loopback, RFC 5737 documentation, link-local, multicast, or reserved IPs). The free `ip-api.com` endpoint is **unencrypted HTTP** and **rate-limited** (45 req/min); results are cached with a 3-second timeout.
* **Gemini Sees Log Text:** When `GEMINI_API_KEY` is configured, up to 200 flagged telemetry records (including attacker-controlled URLs and payloads) are transmitted to the Gemini API for triage summarization. All AI and log outputs remain untrusted data in the console and are strictly escaped before rendering.
