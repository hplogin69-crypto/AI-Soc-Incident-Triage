"""
JECRC SOC Console - Active Response / SOAR IP Blocker (modules/active_response.py)
Automated & manual threat containment with atomic file handling and self-lockout protection.
Student Demonstration Project & Academic Lab - JECRC University.
"""

from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
import streamlit as st

from soar_utils import (
    read_blocked_ips,
    block_ip,
    unblock_ip,
    PROTECTED_IPS
)
from log_analyzer import read_logs_from_file, analyze_logs

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "live_server.log"

st.title("⚡ Active Response (SOAR)")
st.caption("JECRC SOC Console • Automated & Manual Threat Quarantine • Academic Lab")

# Load current blocked list
blocked_records = read_blocked_ips()
blocked_ip_set = {rec.get("ip", "").strip() for rec in blocked_records}

# Read telemetry logs for flagged events and dropped requests
telemetry_records = read_logs_from_file(LOG_FILE)
flagged_events = analyze_logs(telemetry_records)

# Dropped requests: telemetry entries where blocked == True
dropped_requests = [
    entry for entry, _ in telemetry_records
    if entry.get("blocked", False) is True
]

# Extract unique attacker IPs from flagged events
flagged_attacker_ips = sorted(list({
    e.get("ip") for e in flagged_events
    if e.get("ip") and e.get("ip") not in PROTECTED_IPS and e.get("type") != "Blocked Attempt (SOAR Enforced)"
}))

# ------------------------------------------------------------------------------
# KPI Summary Cards
# ------------------------------------------------------------------------------
col_m1, col_m2, col_m3, col_m4 = st.columns(4)
with col_m1:
    st.metric(
        label="Quarantined IPs",
        value=len(blocked_records),
        delta=f"{len(blocked_records)} active blocks" if blocked_records else "0 active",
        delta_color="inverse"
    )
with col_m2:
    st.metric(
        label="Dropped Requests",
        value=len(dropped_requests),
        delta=f"{len(dropped_requests)} intercepted" if dropped_requests else "0 intercepted",
        delta_color="inverse"
    )
with col_m3:
    st.metric(
        label="Flagged Attacker IPs",
        value=len(flagged_attacker_ips)
    )
with col_m4:
    st.metric(
        label="Self-Lockout Protection",
        value="ACTIVE",
        delta="127.0.0.1 Protected"
    )

st.markdown("<br>", unsafe_allow_html=True)

# ------------------------------------------------------------------------------
# Action Tabs: Quarantine Controls & Blocklist Inspection
# ------------------------------------------------------------------------------
tab_quarantine, tab_blocklist, tab_telemetry = st.tabs([
    "🛡️ Quarantine Attacker IP",
    "📋 Active Quarantine Blocklist",
    "🚫 Intercepted Dropped Attempts"
])

# ==============================================================================
# TAB 1: QUARANTINE ATTACKER IP
# ==============================================================================
with tab_quarantine:
    st.markdown("### ⚡ Quarantine Offending IP Address")
    st.caption("Quarantining an IP atomically writes to `logs/blocked_ips.json`. The Flask portal immediately returns HTTP 403 Forbidden on all incoming requests from this IP.")

    col_q1, col_q2 = st.columns([3, 2])

    with col_q1:
        st.markdown("##### Select or Specify Target IP")

        # Choice between flagged IPs or manual entry
        ip_mode = st.radio(
            "Target Source:",
            ["Pick from Flagged Threat Events", "Enter Custom IP Address"],
            horizontal=True
        )

        selected_ip = ""
        if ip_mode == "Pick from Flagged Threat Events":
            if flagged_attacker_ips:
                available_options = [ip for ip in flagged_attacker_ips if ip not in blocked_ip_set]
                if available_options:
                    selected_ip = st.selectbox("Select Flagged Attacker IP:", available_options)
                else:
                    st.info("All currently flagged IPs are already in the quarantine blocklist.")
                    selected_ip = st.text_input("Enter IP Address manually:", placeholder="e.g. 198.51.100.199")
            else:
                st.info("No active attacker IPs flagged in current telemetry. You can enter an IP manually below:")
                selected_ip = st.text_input("Enter IP Address:", placeholder="e.g. 198.51.100.42")
        else:
            selected_ip = st.text_input("Enter IP Address to Quarantine:", placeholder="e.g. 198.51.100.199")

        # Quarantine Reason
        reason_choice = st.selectbox(
            "Primary Threat Vector / Reason:",
            [
                "Repeated SQL Injection attempts (MITRE T1190)",
                "Brute Force credential attack on /login (MITRE T1110)",
                "Cross-Site Scripting (XSS) payload delivery (MITRE T1190)",
                "Unauthorized directory probing / reconnaissance (MITRE T1595)",
                "Possible Account Compromise & Takeover (MITRE T1078, T1110)",
                "Custom Reason..."
            ]
        )

        final_reason = reason_choice
        if reason_choice == "Custom Reason...":
            final_reason = st.text_input("Enter custom reason:", placeholder="e.g. Suspicious high-frequency API burst")

        analyst_tag = st.text_input("Enforcing Analyst:", value="JECRC SOC Lead Analyst")

        # Lockout check and warning
        is_protected = selected_ip.strip().lower() in PROTECTED_IPS if selected_ip else False
        if is_protected:
            st.error("⚠️ **SELF-LOCKOUT PREVENTION ACTIVE:** Action Refused. `127.0.0.1` and `localhost` are hard-protected to prevent console self-lockout.")

        submit_btn = st.button(
            "⚡ Enforce IP Quarantine (SOAR Block)",
            type="primary",
            disabled=(not selected_ip or is_protected),
            use_container_width=True
        )

        if submit_btn:
            ok, msg = block_ip(selected_ip, reason=final_reason, blocked_by=analyst_tag)
            if ok:
                st.success(f"✅ {msg}")
                st.rerun()
            else:
                st.error(f"❌ {msg}")

    with col_q2:
        st.markdown("##### 💡 Active Response Guardrails")
        with st.container(border=True):
            st.markdown("""
            **How SOAR Enforcement Works:**
            1. **Atomic File Storage:** Blocklist is updated atomically via temporary swap (`os.replace`) to ensure zero race conditions.
            2. **Target Portal Middleware:** Flask `@app.before_request` checks `blocked_ips.json` on every request.
            3. **Instant HTTP 403 Drop:** Blocked requests receive a styled `403 Forbidden` response and are logged with `"blocked": true`.
            4. **Self-Lockout Immunity:** `127.0.0.1` / `localhost` cannot be quarantined, protecting administrative console access.
            """)
            st.caption("Academic Note: `X-Forwarded-For` is inspected for lab demonstration simulation.")


# ==============================================================================
# TAB 2: ACTIVE QUARANTINE BLOCKLIST
# ==============================================================================
with tab_blocklist:
    st.markdown("### 📋 Active Quarantined IP Blocklist")
    st.caption("Review all active blocks enforced on the JECRC University Admission Portal.")

    if blocked_records:
        df_blocked = pd.DataFrame(blocked_records)
        df_blocked.columns = ["IP Address", "Quarantine Reason", "Enforced At (UTC)", "Enforcing Analyst"]

        st.dataframe(
            df_blocked,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("---")
        st.markdown("##### 🔓 Release IP from Quarantine (Unblock)")

        col_ub1, col_ub2 = st.columns([3, 1])
        with col_ub1:
            ip_to_unblock = st.selectbox(
                "Select Quarantined IP to Release:",
                [rec.get("ip") for rec in blocked_records]
            )
        with col_ub2:
            st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
            if st.button("🔓 Unblock Selected IP", type="secondary", use_container_width=True):
                if ip_to_unblock:
                    ok, msg = unblock_ip(ip_to_unblock)
                    if ok:
                        st.success(f"✅ {msg}")
                        st.rerun()
                    else:
                        st.error(f"❌ {msg}")
    else:
        st.info("No IP addresses are currently quarantined. Use the 'Quarantine Attacker IP' tab to block malicious origins.")


# ==============================================================================
# TAB 3: INTERCEPTED DROPPED ATTEMPTS
# ==============================================================================
with tab_telemetry:
    st.markdown("### 🚫 Intercepted Dropped Attempts (HTTP 403)")
    st.caption("Real-time telemetry log entries intercepted and dropped by the JECRC SOC Active Response middleware.")

    if dropped_requests:
        df_dropped = pd.DataFrame([
            {
                "Timestamp (UTC)": e.get("timestamp"),
                "Origin IP": e.get("ip"),
                "Method": e.get("method"),
                "Target Endpoint": e.get("endpoint"),
                "Status": e.get("status"),
                "Blocked": e.get("blocked")
            }
            for e in reversed(dropped_requests)
        ])

        st.dataframe(
            df_dropped,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("Zero blocked requests recorded yet. Once an attacker IP is quarantined, incoming requests from that IP will appear here with HTTP 403 status.")
