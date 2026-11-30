"""
JECRC SOC Console - Active Response / SOAR IP Blocker (modules/active_response.py)
Automated and manual threat containment.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import streamlit as st

st.title("⚡ Active Response (SOAR)")
st.caption("JECRC SOC Console • Automated & Manual Threat Containment • Academic Lab")

st.info("ℹ️ **Active Response Module (Phase 3):** This module handles automated & manual IP blocking (SOAR) using atomic shared file `logs/blocked_ips.json` to enforce 403 Forbidden drops directly inside the Flask admission portal.")

st.markdown("""
### 🛡️ Planned SOAR Capabilities:
1. **Attacker IP Quarantine:** Select flagged malicious IPs from real-time telemetry and block them instantly.
2. **Self-Lockout Protection:** Hardcoded guardrails preventing the blocking of `127.0.0.1` and loopback hosts.
3. **Portal Enforcement:** Flask `@app.before_request` middleware intercepting blocked IPs with custom 403 Forbidden page.
4. **Active Blocklist Management:** Real-time table of quarantined IPs with unblock actions and audit history.
""")
