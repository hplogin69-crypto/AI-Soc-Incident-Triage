"""
JECRC SOC Console - Incident Playbooks & SOP Framework (modules/playbooks.py)
Incident Response Playbooks aligned with NIST SP 800-61 Rev. 2.
Student Demonstration Project & Academic Lab - JECRC University.

Playbooks Included:
1. Brute Force Attack (MITRE T1110)
2. SQL Injection (MITRE T1190)
3. Cross-Site Scripting (MITRE T1190)
4. Active Recon / Probing (MITRE T1595)
5. Possible Account Compromise (MITRE T1078, T1110)
6. General Incident Response SOP & Custom Playbook Builder
7. Daily SOC Shift Checklist & Handover Notes Export
"""

import html
import streamlit as st
from datetime import datetime, timezone

# Ensure playbook progress is saved in session state
if "playbook_progress" not in st.session_state:
    st.session_state["playbook_progress"] = {}

if "shift_notes" not in st.session_state:
    st.session_state["shift_notes"] = ""

st.title("📋 Incident Response Playbooks & SOP Framework")
st.caption("JECRC SOC Console • NIST SP 800-61 Rev. 2 Standard Operating Procedures • Academic Lab")

# Top Navigation Tabs
tab_playbooks, tab_general_sop, tab_shift = st.tabs([
    "🛡️ Threat-Specific Playbooks",
    "📘 General Incident SOP & Builder",
    "📝 Daily Shift Checklist & Notes"
])


# ==============================================================================
# TAB 1: THREAT-SPECIFIC PLAYBOOKS (NIST SP 800-61)
# ==============================================================================
with tab_playbooks:
    st.markdown("""
    Select an incident response playbook below. Each playbook guides the analyst through the 5 standard phases:
    **Detection & Analysis**, **Containment**, **Eradication**, **Recovery**, and **Post-Incident Activity**.
    """)

    playbook_choice = st.selectbox(
        "Select Response Playbook:",
        [
            "Brute Force Attack (MITRE T1110)",
            "SQL Injection [SQLi] (MITRE T1190)",
            "Cross-Site Scripting [XSS] (MITRE T1190)",
            "Unauthorized Probing / Recon (MITRE T1595)",
            "Possible Account Compromise (MITRE T1078, T1110)"
        ]
    )

    # Define steps for each playbook
    PLAYBOOKS_DATA = {
        "Brute Force Attack (MITRE T1110)": {
            "severity": "HIGH",
            "mitre": "T1110 - Brute Force / Password Guessing",
            "phases": {
                "Phase 1: Detection & Analysis": [
                    "Identify source IP and spike in HTTP 401 Unauthorized responses on /login",
                    "Verify target username(s) being brute-forced (e.g. admin, faculty, student IDs)",
                    "Check telemetry logs for success flags following failed bursts"
                ],
                "Phase 2: Containment": [
                    "Engage SOAR active response to block attacker IP in logs/blocked_ips.json",
                    "Temporarily lock targeted user accounts if threshold exceeded",
                    "Enable rate limiting or CAPTCHA threshold on /login route"
                ],
                "Phase 3: Eradication": [
                    "Terminate any existing active sessions established by the attacker IP",
                    "Reset credentials for any targeted accounts that show suspicious anomalies",
                    "Verify portal firewall rules are enforcing IP drop"
                ],
                "Phase 4: Recovery": [
                    "Confirm 403 Forbidden enforcement on attacker IP requests",
                    "Notify authorized account owner and verify identity prior to unlock",
                    "Restore normal login rate thresholds once traffic subsides"
                ],
                "Phase 5: Post-Incident Activity": [
                    "Generate AI Incident Triage report and export executive PDF",
                    "Record attacker IP in threat intelligence / blocklist archives",
                    "Update detection thresholds if false negatives were observed"
                ]
            }
        },
        "SQL Injection [SQLi] (MITRE T1190)": {
            "severity": "CRITICAL",
            "mitre": "T1190 - Exploit Public-Facing Application (SQLi)",
            "phases": {
                "Phase 1: Detection & Analysis": [
                    "Analyze payload patterns: detect UNION SELECT, OR 1=1, comment operators ('--, ;--)",
                    "Inspect target endpoint and query parameters (e.g. /apply, course search)",
                    "Check web server error codes (500 Internal Error or DB syntax leak)"
                ],
                "Phase 2: Containment": [
                    "Execute SOAR active response block on the offending IP",
                    "Isolate or put the vulnerable endpoint in maintenance mode if active exploit confirmed",
                    "Enable WAF rule filter for SQL syntax keywords"
                ],
                "Phase 3: Eradication": [
                    "Verify SQLite / DB queries utilize parameterized queries (Prepared Statements)",
                    "Patch input validation routines in app.py to reject non-whitelisted characters",
                    "Ensure database user account has least-privilege permissions"
                ],
                "Phase 4: Recovery": [
                    "Perform database integrity check and verify no unauthorized table modification",
                    "Confirm no sensitive admission data or credentials were leaked",
                    "Redeploy patched endpoint to staging and verify clean response"
                ],
                "Phase 5: Post-Incident Activity": [
                    "Document root cause and query parameters in incident report",
                    "Run unit test suite (log_analyzer.py) to prevent regression",
                    "Archive attacker payloads for WAF signature tuning"
                ]
            }
        },
        "Cross-Site Scripting [XSS] (MITRE T1190)": {
            "severity": "HIGH",
            "mitre": "T1190 - Exploit Public-Facing Application (XSS)",
            "phases": {
                "Phase 1: Detection & Analysis": [
                    "Identify reflected or stored script tags: <script>, onerror=, javascript:, <img>",
                    "Determine whether payload was submitted via /apply form inputs or URL parameters",
                    "Verify if payload is executed or escaped in browser rendering"
                ],
                "Phase 2: Containment": [
                    "Block attacker IP via Active Response console",
                    "Purge any unescaped applicant records from the database or pending queue",
                    "Enforce strict Content-Security-Policy (CSP) headers"
                ],
                "Phase 3: Eradication": [
                    "Enforce HTML contextual output encoding (e.g., Jinja2 autoescape / bleach)",
                    "Implement client-side and server-side input sanitation on all text fields",
                    "Set HttpOnly and SameSite flags on all portal session cookies"
                ],
                "Phase 4: Recovery": [
                    "Validate that test payloads in /apply render safely as harmless text entities",
                    "Verify no session hijacking or admin cookie theft occurred",
                    "Re-enable form submission for valid applicants"
                ],
                "Phase 5: Post-Incident Activity": [
                    "Export incident documentation via Gemini AI Triage module",
                    "Conduct automated security scan on all portal input forms",
                    "Hold post-mortem review with portal developers"
                ]
            }
        },
        "Unauthorized Probing / Recon (MITRE T1595)": {
            "severity": "MEDIUM",
            "mitre": "T1595 - Active Scanning & Vulnerability Enumeration",
            "phases": {
                "Phase 1: Detection & Analysis": [
                    "Observe high volume of HTTP 404/403 responses within short duration (<30s)",
                    "Identify probed paths (e.g., /.env, /.git, /admin, /wp-admin, /phpmyadmin)",
                    "Check User-Agent string for automated scanner signatures (sqlmap, gobuster, nikto)"
                ],
                "Phase 2: Containment": [
                    "Apply automated or manual IP block via SOAR module",
                    "Configure web server / Flask to return uniform 404 responses for non-existent paths",
                    "Rate-limit rapid scanning requests from single source IP"
                ],
                "Phase 3: Eradication": [
                    "Confirm hidden files (.env, .git, backup archives) are inaccessible outside webroot",
                    "Disable web server directory listing and information disclosure headers",
                    "Remove unused legacy test scripts or mock endpoints"
                ],
                "Phase 4: Recovery": [
                    "Verify scanning traffic terminates or receives 403 Forbidden drop",
                    "Monitor server telemetry for IP rotation or secondary attack phase",
                    "Confirm legitimate student access is unaffected"
                ],
                "Phase 5: Post-Incident Activity": [
                    "Update IP threat intel list with scanner origins",
                    "Incorporate common directory paths into automated intrusion rules",
                    "Record scan metrics in weekly SOC digest"
                ]
            }
        },
        "Possible Account Compromise (MITRE T1078, T1110)": {
            "severity": "CRITICAL",
            "mitre": "T1078 / T1110 - Valid Accounts / Account Takeover",
            "phases": {
                "Phase 1: Detection & Analysis": [
                    "Verify rule trigger: Successful login immediately following 3+ failed attempts from same IP",
                    "Inspect compromised account identity, role, and privileges",
                    "Cross-reference source IP location against normal user baseline"
                ],
                "Phase 2: Containment": [
                    "Immediately invalidate all active sessions for the compromised account",
                    "Block attacker IP via JECRC SOC Active Response",
                    "Lock the compromised user account to prevent further unauthorized access"
                ],
                "Phase 3: Eradication": [
                    "Initiate mandatory password reset with secure temporary token",
                    "Audit all actions, submissions, or modifications executed during session",
                    "Check for backdoor accounts or altered contact details"
                ],
                "Phase 4: Recovery": [
                    "Contact the legitimate account holder via secondary channel (phone/in-person)",
                    "Enforce Multi-Factor Authentication (MFA) upon account restoration",
                    "Re-enable account access following verified identity confirmation"
                ],
                "Phase 5: Post-Incident Activity": [
                    "Generate comprehensive AI incident report and root cause breakdown",
                    "Preserve all forensic log evidence for student lab documentation",
                    "Present findings in SOC shift handover meeting"
                ]
            }
        }
    }

    pb_info = PLAYBOOKS_DATA[playbook_choice]

    col_meta1, col_meta2 = st.columns([3, 1])
    with col_meta1:
        st.markdown(f"#### 🎯 {playbook_choice}")
        st.markdown(f"**MITRE ATT&CK Mapping:** `{pb_info['mitre']}`")
    with col_meta2:
        badge_class = "badge-crit" if pb_info["severity"] == "CRITICAL" else ("badge-high" if pb_info["severity"] == "HIGH" else "badge-med")
        escaped_sev = html.escape(str(pb_info['severity']))
        escaped_cls = html.escape(badge_class)
        st.markdown(f"<div style='text-align:right;'><span class='{escaped_cls}'>SEVERITY: {escaped_sev}</span></div>", unsafe_allow_html=True)

    st.markdown("---")

    # Calculate overall progress
    total_steps = sum(len(steps) for steps in pb_info["phases"].values())
    pb_key_prefix = f"pb_{playbook_choice}_"

    checked_steps = 0
    for phase_name, steps in pb_info["phases"].items():
        for idx, step_text in enumerate(steps):
            step_key = f"{pb_key_prefix}_{phase_name}_{idx}"
            if st.session_state["playbook_progress"].get(step_key, False):
                checked_steps += 1

    progress_pct = int((checked_steps / total_steps) * 100) if total_steps > 0 else 0

    st.markdown(f"**Playbook Completion: {progress_pct}%** ({checked_steps}/{total_steps} actions complete)")
    st.progress(progress_pct / 100.0)

    # Render interactive checklist by NIST phase
    for phase_name, steps in pb_info["phases"].items():
        with st.expander(f"📌 {phase_name}", expanded=True):
            for idx, step_text in enumerate(steps):
                step_key = f"{pb_key_prefix}_{phase_name}_{idx}"
                current_val = st.session_state["playbook_progress"].get(step_key, False)
                checked = st.checkbox(step_text, value=current_val, key=step_key)
                if checked != current_val:
                    st.session_state["playbook_progress"][step_key] = checked
                    st.rerun()

    col_btn1, col_btn2 = st.columns([1, 4])
    with col_btn1:
        if st.button("Reset Playbook", type="secondary"):
            for phase_name, steps in pb_info["phases"].items():
                for idx in range(len(steps)):
                    step_key = f"{pb_key_prefix}_{phase_name}_{idx}"
                    st.session_state["playbook_progress"][step_key] = False
            st.success("Playbook progress reset.")
            st.rerun()


# ==============================================================================
# TAB 2: GENERAL INCIDENT RESPONSE SOP & BUILDER
# ==============================================================================
with tab_general_sop:
    st.markdown("### 📘 General Incident Response Framework (NIST SP 800-61)")
    st.markdown("""
    The **JECRC SOC General Incident Response Framework** outlines the standard operating procedure (SOP) 
    followed for every security incident detected across the university admission portal and network assets.
    """)

    st.markdown("""
    | Phase | Objective | Key SOC Actions |
    |---|---|---|
    | **1. Preparation** | Maintain tooling, telemetry & defense readiness | Verify `live_server.log` logging, review WAF rules, test SOAR blocker. |
    | **2. Detection & Analysis** | Identify anomalous vectors & correlate MITRE TTPs | Run rule-based regex analyzer, inspect telemetry payloads, correlate by IP. |
    | **3. Containment** | Stop threat spread & isolate compromised assets | SOAR IP block in `blocked_ips.json`, session invalidation, credential lock. |
    | **4. Eradication & Recovery** | Eliminate root cause & restore normal operations | Patch source vulnerabilities (`app.py`), DB integrity audit, verify fix. |
    | **5. Post-Incident Review** | Document findings & improve detection engineering | Generate Gemini AI triage report, archive evidence, update unit tests. |
    """)

    st.markdown("---")
    st.markdown("### 🛠️ Custom Incident Playbook Builder")
    st.caption("Design and save a tailored standard operating procedure for university applications.")

    with st.form("custom_playbook_form"):
        col_cp1, col_cp2 = st.columns(2)
        with col_cp1:
            custom_title = st.text_input("Playbook Title / Threat Name:", value="Custom Denial of Service / API Flooding")
            custom_target = st.text_input("Target System / Asset:", value="JECRC Admission Portal (app.py)")
            custom_severity = st.selectbox("Assigned Severity:", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with col_cp2:
            custom_mitre = st.text_input("MITRE ATT&CK Mapping:", value="T1498 - Network Denial of Service")
            custom_responder = st.text_input("Primary Lead / Responder:", value="JECRC Student SOC Lead")
            custom_escalation = st.text_input("Escalation Contact:", value="soc-lead@jecrcu.edu.in")

        custom_detection = st.text_area(
            "Phase 1: Detection Criteria & Alerts:",
            value="1. Monitor request rate exceeding 100 req/min from single IP.\n2. Correlate with HTTP 503 / 504 server overload responses.\n3. Verify network telemetry spike."
        )
        custom_containment = st.text_area(
            "Phase 2: Immediate Containment Actions:",
            value="1. Add IP to blocked_ips.json via Active Response.\n2. Enable Nginx / Cloudflare rate-limiting threshold.\n3. Temporarily cache static assets."
        )
        custom_recovery = st.text_area(
            "Phase 3: Eradication & Recovery Actions:",
            value="1. Verify web server CPU/RAM utilization normalizes.\n2. Audit connection pool health.\n3. Reopen endpoint to legitimate student applicants."
        )

        submitted = st.form_submit_button("💾 Generate & Preview Custom Playbook", type="primary")
        if submitted:
            st.success(f"Custom Playbook '{custom_title}' formulated successfully!")
            playbook_export = f"""# JECRC SOC Playbook: {custom_title}
**Target Asset:** {custom_target}
**Severity:** {custom_severity}
**MITRE ATT&CK:** {custom_mitre}
**Incident Responder:** {custom_responder} | Escalation: {custom_escalation}
**Created:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}

---
## Phase 1: Detection & Analysis
{custom_detection}

## Phase 2: Containment
{custom_containment}

## Phase 3: Eradication & Recovery
{custom_recovery}

---
*Generated by JECRC SOC Console Playbook Framework (Academic Lab)*
"""
            st.download_button(
                label="📥 Download Custom Playbook (.md)",
                data=playbook_export,
                file_name=f"Playbook_{custom_title.replace(' ', '_')}.md",
                mime="text/markdown",
                use_container_width=True
            )


# ==============================================================================
# TAB 3: DAILY SOC SHIFT CHECKLIST & HANDOVER NOTES
# ==============================================================================
with tab_shift:
    st.markdown("### 📝 SOC Daily Shift Handover & Operations Checklist")
    st.caption("Standard operating checklist for shift changes and incident audits.")

    col_chk1, col_chk2 = st.columns(2)
    with col_chk1:
        st.markdown("##### 🔍 Shift Handover Checklist")
        chk_alerts = st.checkbox("Review all active alerts in Live Threat Monitor", value=False)
        chk_blocked = st.checkbox("Audit active entries in blocked_ips.json (SOAR)", value=False)
        chk_health = st.checkbox("Verify target portal online health status (Port 5000)", value=True)
        chk_integrity = st.checkbox("Confirm telemetry log file size and recording integrity", value=True)
        chk_triage = st.checkbox("Ensure all Critical incidents have AI Triage reports generated", value=False)

    with col_chk2:
        st.markdown("##### 📋 Shift Duty Details")
        st.text_input("Analyst Name / Roll No:", value="Student Analyst (JECRC SOC)", key="shift_analyst")
        st.text_input("Shift Window:", value=f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')} Morning Shift", key="shift_window")

    st.markdown("---")
    st.markdown("##### ✍️ Analyst Shift Notes & Observations")
    shift_notes = st.text_area(
        "Enter shift notes, flagged anomalies, or handover instructions:",
        value=st.session_state.get("shift_notes", ""),
        height=150,
        placeholder="e.g. Investigated repeated SQLi attempts on /apply endpoint. Attacker IP blocked via SOAR. Portal health stable."
    )
    st.session_state["shift_notes"] = shift_notes

    shift_summary_text = f"""=======================================================
JECRC SOC CONSOLE - DAILY SHIFT SUMMARY REPORT
=======================================================
Date / Time: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
Analyst: {st.session_state.get('shift_analyst', 'Student Analyst')}
Shift: {st.session_state.get('shift_window', 'Regular Shift')}
Target System: JECRC University Admission Portal

CHECKLIST VERIFICATION:
- Review Active Alerts: {'[X] DONE' if chk_alerts else '[ ] PENDING'}
- Audit Blocked IPs: {'[X] DONE' if chk_blocked else '[ ] PENDING'}
- Portal Online Health: {'[X] VERIFIED' if chk_health else '[ ] PENDING'}
- Telemetry Integrity: {'[X] VERIFIED' if chk_integrity else '[ ] PENDING'}
- Critical Incident Triage: {'[X] COMPLETED' if chk_triage else '[ ] PENDING'}

ANALYST OBSERVATIONS & HANDOVER NOTES:
{shift_notes if shift_notes.strip() else 'No special shift anomalies recorded.'}

=======================================================
Academic Lab - JECRC University Cybersecurity Project
=======================================================
"""

    st.download_button(
        label="📥 Download Shift Notes (.txt)",
        data=shift_summary_text,
        file_name=f"JECRC_SOC_Shift_Notes_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.txt",
        mime="text/plain",
        use_container_width=True
    )
