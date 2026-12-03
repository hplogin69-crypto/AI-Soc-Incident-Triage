# JECRC SOC Console
### AI-Driven Incident Triage & Root Cause Analysis (RCA) System
**[Student / Academic Demonstration Project]**

A modular Security Operations Center (SOC) Console and threat response platform built for **JECRC University (Jaipur, Rajasthan, India)**. Features a live target admission portal, an adversarial attack traffic simulator, automated MITRE ATT&CK detection rules, dark-theme Plotly telemetry analytics, Google Gemini 3.5 Flash incident triage with untrusted data isolation, and 1-page executive PDF forensic reports.

---

## 🌟 System Architecture

```mermaid
flowchart TD
    subgraph TrafficSource ["Adversary & User Traffic"]
        Sim["Attack Simulator<br/>(attack_simulator.py)"]
        User["Legitimate Student Traffic"]
    end

    subgraph WebPortal ["Target Web Application (Port 5000)"]
        Flask["JECRC University Portal<br/>(app.py - Jaipur, India)"]
    end

    subgraph TelemetryStore ["Shared Live Telemetry"]
        LogFile[("live_server.log<br/>JSON Lines Format")]
    end

    subgraph DetectionEngine ["Detection & Analysis Core"]
        Analyzer["Rule-Based Threat Analyzer<br/>(log_analyzer.py)"]
        MITRE["MITRE ATT&CK Mapping<br/>(T1110, T1190, T1595)"]
        Analyzer --> MITRE
    end

    subgraph AIService ["AI Triage & Forensics"]
        Gemini["Google Gemini 3.5 Flash<br/>(ai_triage.py)"]
        PDFGen["1-Page Executive PDF Export<br/>(report_generator.py)"]
    end

    subgraph SOCDashboard ["SOC Dashboard (Port 8501)"]
        Streamlit["Security Operations Dashboard<br/>(dashboard.py)"]
    end

    Sim -->|HTTP Requests with Spoofed IPs| Flask
    User -->|Benign HTTP Requests| Flask
    Flask -->|Append JSON Lines| LogFile
    LogFile -->|Real-Time Ingestion| Analyzer
    Analyzer -->|Structured Threats| Streamlit
    Streamlit -->|Flagged Events (Cap 200)| Gemini
    Gemini -->|Root Cause Analysis & Triage| Streamlit
    Streamlit -->|Generate PDF Report| PDFGen
```

---

## 📁 Project Structure

```
.
├── app.py                     # Target Flask web app (JECRC University Portal, Port 5000)
├── dashboard.py               # Streamlit SOC Dashboard (Port 8501)
├── log_analyzer.py            # Rule-based threat detection with MITRE ATT&CK mappings
├── ai_triage.py               # Google Gemini triage & Root Cause Analysis integration
├── report_generator.py        # 1-page incident PDF report generator using fpdf2
├── attack_simulator.py        # CLI script to simulate legitimate & malicious traffic
├── requirements.txt           # Python package dependencies
├── .env                       # Environment variables (API keys, secrets)
├── .gitignore                 # Excludes .env, venv/, and log files
├── README.md                  # System documentation & setup guide
│
├── logs/
│   └── live_server.log        # Real-time JSON Lines telemetry stream
│
├── templates/
│   ├── base.html              # JECRC University master layout (Deep Navy / Academic Gold theme)
│   ├── index.html             # Landing page with hero, placement stats in INR (₹), academic cards
│   ├── apply.html             # Admission form & confirmation screen
│   ├── courses.html           # Academic catalog with search filter (?q=)
│   ├── login.html             # Staff portal login (admin / password123)
│   ├── admin.html             # Protected admission reviewer dashboard
│   ├── 403.html               # Styled 403 Forbidden security error page
│   └── 404.html               # Styled 404 Not Found error page
│
└── static/
    ├── css/
    │   └── style.css          # Design system stylesheet
    ├── images/
    │   └── jecrc_logo.png     # Official JECRC University Logo asset
    └── js/
        └── main.js            # Client-side UI enhancements
```

---

## 🛡️ Threat Detection & MITRE ATT&CK Mappings

| Threat Category | Target Endpoint | Detection Method | MITRE ATT&CK ID |
|---|---|---|---|
| **Brute Force** | `/login` | Tracking failed logins ($\ge 3$) by IP | **T1110** |
| **SQL Injection (SQLi)** | `/courses`, `/apply` | Regex matching (`' OR 1=1`, `UNION SELECT`, `--`) across input parameters | **T1190** |
| **Cross-Site Scripting (XSS)** | `/apply` | Regex matching (`<script>`, `onerror=`, `javascript:`, `<svg/onload>`) across form inputs | **T1190** |
| **Unauthorized Probing** | `/admin`, `/.env`, `/wp-admin`, `/config` | HTTP 403/404 responses on restricted endpoints | **T1595** |

---

## ⚙️ Quick Start Guide (Windows)

### Step 1: Activate Virtual Environment
Open a PowerShell terminal in the project directory:

```powershell
# Activate the existing virtual environment
.\venv\Scripts\Activate.ps1
```

*(If script execution is disabled in PowerShell, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first).*

---

### Step 2: Configure Gemini API Key
Open `.env` in any text editor and paste your Gemini API key:

```env
GEMINI_API_KEY=your_actual_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash
FLASK_SECRET_KEY=change_me
```

> **Note**: If you don't have a Gemini API key yet, the system automatically falls back to an **intelligent rule-based triage report generator**, so demos and testing work seamlessly offline!

---

### Step 3: Launch Both Applications

You can run both servers in separate PowerShell terminals:

#### Terminal 1: Start Target Admission Portal (Port 5000)
```powershell
.\venv\Scripts\Activate.ps1
python app.py
```
👉 Open your browser to: **http://127.0.0.1:5000**
- Test credentials: Username: `admin`, Password: `password123`

#### Terminal 2: Start FastAPI Engine API (Port 8000, Localhost Only)
Set `ENGINE_API_KEY` in `.env` (see `.env.example`; generate one via `python -c "import secrets; print(secrets.token_hex(32))"`):
```powershell
.\venv\Scripts\Activate.ps1
uvicorn engine_api:app --host 127.0.0.1 --port 8000
```
👉 Swagger API documentation: **http://127.0.0.1:8000/docs** (all `/api/*` endpoints require `X-API-Key` matching `ENGINE_API_KEY`; CORS is disabled).

#### Terminal 3: Start Streamlit SOC Dashboard (Port 8501)
```powershell
.\venv\Scripts\Activate.ps1
streamlit run dashboard.py --server.address 127.0.0.1
```
👉 Open your browser to: **http://127.0.0.1:8501**

### 🔒 Run Locally & Security Binding

For strict local security isolation, always execute:
```powershell
streamlit run dashboard.py --server.address 127.0.0.1
```

> [!CAUTION]
> **Localhost Binding Security Notice:** The JECRC SOC Console is designed as an internal administrative workstation and academic lab tool. It currently does not feature user authentication or role-based access control. Consequently, **it must never be exposed beyond localhost (`127.0.0.1`)** or bound to `0.0.0.0` on untrusted, shared, or public networks. Exposing the console externally could allow unauthorized individuals to execute active response IP quarantines or manipulate forensic telemetry.

---

### Step 4: Run the Attack Simulator (Demo Traffic)

Open a third terminal to dispatch traffic:

```powershell
.\venv\Scripts\Activate.ps1

# Run the complete demonstration traffic suite:
python attack_simulator.py --all
```

Or run individual scenarios:
- `python attack_simulator.py --normal` : Benign student browsing
- `python attack_simulator.py --bruteforce` : Credential stuffing attack (T1110)
- `python attack_simulator.py --sqli` : SQL injection probes (T1190)
- `python attack_simulator.py --xss` : Cross-site scripting injection (T1190)
- `python attack_simulator.py --probe` : Unauthorized path probing (T1595)

---

## 🖥️ SOC Dashboard Features

1. **Executive Metric Cards**: Real-time counter of total requests, flagged alerts, and breakdown per attack vector.
2. **Flagged Security Events Table**: Filter by origin IP or attack classification with full evidence snippets and MITRE ATT&CK technique IDs.
3. **Automated AI Incident Triage**: Sends flagged telemetry lines to Gemini 2.5 Flash with strict untrusted data isolation prompts to generate:
   - Incident Type & Severity Rating (Low, Medium, High, Critical)
   - Attacker IP Profile & Timeline
   - Plain-English Root Cause Analysis (RCA)
   - Step-by-Step Remediation Plan
4. **1-Page Executive PDF Report Export**: Clean single-page executive PDF download with color-coded severity badges and remediation checklist.
5. **Session State Persistence**: Triage reports and generated PDF bytes remain preserved across dashboard reloads.
6. **Telemetry Management**: Manual refresh, optional 5-second live auto-refresh toggle (auto-disabled during triage), and safe log clearing with confirmation.
7. **SOC Playbooks Framework**: Phases follow the classic incident-handling lifecycle; see NIST SP 800-61 Rev. 3 (2025), which supersedes Rev. 2 and aligns incident response with CSF 2.0.
8. **OSINT Threat Intel & 3D Threat Globe (`/osint`)**: Offline-first IP classification (`Loopback`, `RFC 1918`, `RFC 5737`, `Public Routable`), telemetry enrichment, lab simulator geolocation (`simulated=true` badge), and an interactive locally bundled Plotly orthographic 3D threat globe centered on JECRC SOC (Jaipur).

---

## ⚠️ Known Limitations & Security Considerations

* **Optional Live OSINT Geolocation (`OSINT_ENABLE_LIVE_LOOKUP`):** Live external IP lookup is **OFF by default**. When explicitly enabled (`OSINT_ENABLE_LIVE_LOOKUP=true`), only `Public Routable` IPs are queried against `http://ip-api.com/json/{ip}` (never private, loopback, RFC 5737 documentation, link-local, multicast, or reserved addresses). Note that the free `ip-api.com` tier uses **unencrypted HTTP** and is **rate-limited** (45 requests/minute), so results are cached in memory with a 3-second timeout and fallback cleanly to `"No location data"` on failures or rate limits.

* **`X-Forwarded-For` Header Trust:** The target Flask portal (`app.py`) inspects the `X-Forwarded-For` HTTP header to determine the client IP address. This design is implemented strictly for **student and academic demonstration purposes**, enabling the local attack simulator script (`attack_simulator.py`) to simulate diverse attacker IPs (e.g., `198.51.100.42`, `203.0.113.88`, `192.0.2.77`, `198.51.100.199`) from a single machine.
* **Production Deployment Note:** In an enterprise or production environment, trusting untrusted `X-Forwarded-For` headers can allow malicious actors to spoof legitimate IPs to evade detection or trigger denial-of-service by causing benign IPs to be blocked. Production architectures must:
  1. Strip or sanitize client-supplied `X-Forwarded-For` headers at the reverse proxy (e.g. Nginx, Cloudflare, AWS ALB).
  2. Enforce active IP blocking at the network edge, cloud Web Application Firewall (WAF), or Linux `iptables`/`nftables` packet filter rather than application-layer middleware.
* **Atomic Shared State:** Active response blocklists (`logs/blocked_ips.json`) are synchronized between the SOC console and web server using atomic write-and-replace (`os.replace`) to ensure thread-safety and process isolation without requiring external database dependencies.
* **Untrusted Log-Derived Data:** Log-derived strings returned by `engine_api.py` (such as `ip`, `endpoint`, `inputs`, `details`, and `raw_line`) are raw attacker-controlled data and are intentionally returned unescaped in JSON. **Every client consuming the Engine API must escape these values before rendering** (e.g., `html.escape()` in Python, `<%= %>` in EJS, and `textContent` in DOM JavaScript).
* **Current Threat Level Calculation Rule (`console/src/posture.js`):**
  * **Offline**: Engine API (`127.0.0.1:8000`) is unreachable.
  * **Critical**: `>= 1` flagged event has severity `Critical` (e.g., `Possible Account Compromise`).
  * **High**: `0` `Critical` events and `>= 1` flagged event has severity `High` (e.g., `SQLi`, `XSS`, `Brute Force`).
  * **Elevated**: `0` `Critical`/`High` events and `>= 1` flagged event has severity `Medium` (e.g., `Unauthorized Probing / Recon`).
  * **Low**: `0` `Critical`/`High`/`Medium` events (empty telemetry or `Info`-only blocked attempts).

