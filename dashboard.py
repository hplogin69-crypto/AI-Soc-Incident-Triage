"""
Security Operations Center (SOC) Dashboard (dashboard.py)
Streamlit application running on Port 8501.

Provides real-time threat detection metrics, live telemetry exploration,
AI-driven incident triage via Google Gemini, and 1-page PDF forensic report export.
"""

import os
import json
import time
from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
import streamlit as st
from dotenv import load_dotenv

# Import local analysis, AI triage, and report generation modules
from log_analyzer import read_logs_from_file, analyze_logs
from ai_triage import run_ai_triage
from report_generator import generate_pdf_report

# Load environment configuration
load_dotenv()

LOG_FILE = Path(__file__).resolve().parent / "logs" / "live_server.log"

# Page Configuration & Professional Styling
st.set_page_config(
    page_title="SOC Security Dashboard | AI Incident Triage",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom SOC CSS styling
st.markdown("""
<style>
    .metric-card {
        background-color: #0E1B33;
        border: 1px solid #1E293B;
        border-radius: 8px;
        padding: 16px;
        color: #F8FAFC;
    }
    .stMetric {
        background-color: #0F172A;
        border: 1px solid #1E293B;
        border-radius: 6px;
        padding: 12px 16px;
    }
    .badge-crit {
        background-color: #7F1D1D;
        color: #FECACA;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-warn {
        background-color: #78350F;
        color: #FDE68A;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .header-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-bottom: 12px;
        border-bottom: 2px solid #1E293B;
        margin-bottom: 20px;
    }
</style>
""", unsafe_allow_html=True)


# ==============================================================================
# Session State Initialization
# ==============================================================================

if "ai_report_text" not in st.session_state:
    st.session_state["ai_report_text"] = None

if "ai_report_source" not in st.session_state:
    st.session_state["ai_report_source"] = None

if "pdf_report_bytes" not in st.session_state:
    st.session_state["pdf_report_bytes"] = None

if "is_triaging" not in st.session_state:
    st.session_state["is_triaging"] = False

if "confirm_clear" not in st.session_state:
    st.session_state["confirm_clear"] = False


# ==============================================================================
# Telemetry Retrieval & Analysis
# ==============================================================================

# Parse JSON Lines safely line by line (skipping corrupted records)
parsed_records = read_logs_from_file(LOG_FILE)
total_requests = len(parsed_records)

# Run Rule-Based Threat Detection
flagged_events = analyze_logs(parsed_records)
total_flagged = len(flagged_events)

# Compute vector breakdowns
brute_force_count = sum(1 for e in flagged_events if "Brute Force" in e.get("type", ""))
sqli_count = sum(1 for e in flagged_events if "SQL Injection" in e.get("type", ""))
xss_count = sum(1 for e in flagged_events if "Cross-Site Scripting" in e.get("type", ""))
probing_count = sum(1 for e in flagged_events if "Probing" in e.get("type", ""))
compromise_count = sum(1 for e in flagged_events if "Account Compromise" in e.get("type", ""))


# ==============================================================================
# Sidebar & Global Operational Controls
# ==============================================================================

with st.sidebar:
    st.markdown("### 🛡️ SOC Control Deck")
    st.markdown(f"**Target Host:** `localhost:5000`")
    st.markdown(f"**Log File:** `{LOG_FILE.name}`")
    st.markdown(f"**Status:** {'🟢 Active' if LOG_FILE.exists() else '⚪ No Logs'}")
    
    st.divider()

    # Manual Refresh
    if st.button("🔄 Refresh Telemetry Logs", use_container_width=True):
        st.rerun()

    # Auto-Refresh Toggle (OFF by default)
    # Requirement: Automatically turn off while AI triage or PDF generation is active
    auto_refresh_enabled = st.toggle("⏱️ Live Auto-Refresh (5s)", value=False, disabled=st.session_state["is_triaging"])

    st.divider()

    # Clear Logs Action with Confirmation
    st.markdown("#### 🗑️ Telemetry Reset")
    if not st.session_state["confirm_clear"]:
        if st.button("Clear Telemetry Logs", type="secondary", use_container_width=True):
            st.session_state["confirm_clear"] = True
            st.rerun()
    else:
        st.warning("Are you sure? This will truncate live_server.log.")
        col_c1, col_c2 = st.columns(2)
        with col_c1:
            if st.button("Confirm", type="primary", use_container_width=True):
                try:
                    if LOG_FILE.exists():
                        with open(LOG_FILE, "w", encoding="utf-8") as f:
                            f.write("")
                    st.session_state["ai_report_text"] = None
                    st.session_state["pdf_report_bytes"] = None
                    st.session_state["confirm_clear"] = False
                    st.success("Telemetry logs cleared.")
                    time.sleep(0.5)
                    st.rerun()
                except Exception as e:
                    st.error(f"Error clearing logs: {e}")
        with col_c2:
            if st.button("Cancel", use_container_width=True):
                st.session_state["confirm_clear"] = False
                st.rerun()

    st.divider()
    st.markdown("#### ⚙️ AI Engine Status")
    configured_model = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
    gemini_key = os.getenv("GEMINI_API_KEY", "")
    has_custom_key = gemini_key and gemini_key != "your_api_key_here"

    if has_custom_key:
        st.success(f"Gemini API: Connected ({configured_model})")
    else:
        st.info("Gemini API: Key not set (Using Deterministic Rule-Based Fallback)")


# ==============================================================================
# Header & Executive Summary KPI Cards
# ==============================================================================

st.title("🛡️ AI-Driven Incident Triage & Root Cause Analysis System")
st.caption(f"JECRC University Security Operations Center (Jaipur, India) • Telemetry Synchronized at {datetime.now(timezone.utc).strftime('%H:%M:%S UTC')}")

# Active Threat Alert Banner
if total_flagged > 0:
    threat_parts = []
    if compromise_count:
        threat_parts.append(f"{compromise_count} Compromise (T1078)")
    if brute_force_count:
        threat_parts.append(f"{brute_force_count} Brute Force (T1110)")
    if sqli_count:
        threat_parts.append(f"{sqli_count} SQLi (T1190)")
    if xss_count:
        threat_parts.append(f"{xss_count} XSS (T1190)")
    if probing_count:
        threat_parts.append(f"{probing_count} Probing (T1595)")

    st.error(
        f"🚨 **ACTIVE SECURITY ALERT:** {total_flagged} hostile security event(s) flagged! "
        f"Observed: {' | '.join(threat_parts)}. "
        "Click 'Run AI Incident Triage' below to perform automated forensic root cause analysis."
    )
elif total_requests > 0:
    st.success("🟢 **ALL SYSTEMS SECURE:** Normal telemetry traffic observed. No active cyber threats detected.")

# Metrics Row
col1, col2, col3, col4, col5, col6, col7 = st.columns(7)

with col1:
    st.metric(label="Total Requests", value=total_requests)

with col2:
    st.metric(label="Flagged Incidents", value=total_flagged, delta=f"{total_flagged} alerts" if total_flagged else "0 alerts", delta_color="inverse")

with col3:
    st.metric(label="Compromise (T1078)", value=compromise_count)

with col4:
    st.metric(label="Brute Force (T1110)", value=brute_force_count)

with col5:
    st.metric(label="SQLi (T1190)", value=sqli_count)

with col6:
    st.metric(label="XSS (T1190)", value=xss_count)

with col7:
    st.metric(label="Probing (T1595)", value=probing_count)

st.markdown("<br>", unsafe_allow_html=True)


# ==============================================================================
# Incident Triage & AI Root Cause Analysis Section
# ==============================================================================

st.subheader("🤖 Automated Incident Triage & Forensic Root Cause Analysis")

triage_col1, triage_col2 = st.columns([2, 1])

with triage_col1:
    st.write(
        "Analyze flagged security anomalies with Google Gemini (or deterministic offline rule-based fallback). "
        "Generates classification, attacker attribution, plain-English root causes, and remediation guidance."
    )

with triage_col2:
    run_triage_btn = st.button("🚀 Run AI Incident Triage", type="primary", use_container_width=True, disabled=total_flagged == 0)

# Execute Triage
if run_triage_btn:
    st.session_state["is_triaging"] = True
    with st.spinner("Analyzing telemetry stream and generating forensic RCA report..."):
        report_text, is_ai, status_msg = run_ai_triage(flagged_events)
        
        # Cache in session state
        st.session_state["ai_report_text"] = report_text
        st.session_state["ai_report_source"] = "Gemini 2.5 Flash" if is_ai else "Deterministic Rule-Based Fallback Engine"
        
        # Generate 1-page PDF
        pdf_bytes = generate_pdf_report(
            flagged_events=flagged_events,
            triage_text=report_text,
            target_name="JECRC University Admission Portal (Jaipur, India)",
            generated_by=f"AI Incident Triage ({st.session_state['ai_report_source']})"
        )
        st.session_state["pdf_report_bytes"] = pdf_bytes
        st.session_state["is_triaging"] = False

# Render Report if present in session state (Preserved across reruns/refreshes)
if st.session_state.get("ai_report_text"):
    st.markdown("---")
    top_bar_col, dl_col = st.columns([3, 1])
    with top_bar_col:
        st.markdown(f"#### 📄 Incident Triage Report (`Engine: {st.session_state.get('ai_report_source')}`)")
    with dl_col:
        if st.session_state.get("pdf_report_bytes"):
            st.download_button(
                label="📥 Download 1-Page PDF Report",
                data=st.session_state["pdf_report_bytes"],
                file_name=f"Incident_Triage_RCA_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                mime="application/pdf",
                type="primary",
                use_container_width=True
            )

    # Display Report Markdown in a styled container
    with st.container(border=True):
        st.markdown(st.session_state["ai_report_text"])


# ==============================================================================
# Flagged Security Events Table
# ==============================================================================

st.markdown("---")
st.subheader("🚨 Flagged Threat Events (Rule-Based Detection)")

if flagged_events:
    # Filter controls
    f_col1, f_col2 = st.columns([2, 1])
    with f_col1:
        types_available = ["All Attack Types"] + sorted(list({e["type"] for e in flagged_events}))
        selected_type = st.selectbox("Filter by Threat Type:", types_available)
    with f_col2:
        ips_available = ["All IPs"] + sorted(list({e["ip"] for e in flagged_events}))
        selected_ip = st.selectbox("Filter by Origin IP:", ips_available)

    # Apply filters
    filtered_events = flagged_events
    if selected_type != "All Attack Types":
        filtered_events = [e for e in filtered_events if e["type"] == selected_type]
    if selected_ip != "All IPs":
        filtered_events = [e for e in filtered_events if e["ip"] == selected_ip]

    # Convert to presentation DataFrame
    df_events = []
    for ev in reversed(filtered_events):  # Most recent first
        df_events.append({
            "MITRE ATT&CK": ev.get("mitre_id", ""),
            "Threat Classification": ev.get("type", ""),
            "Attacker IP": ev.get("ip", ""),
            "Timestamp": ev.get("timestamp", ""),
            "Method": ev.get("method", ""),
            "Target Endpoint": ev.get("endpoint", ""),
            "HTTP Status": ev.get("status", ""),
            "Evidence / Details": ev.get("details", "")
        })

    st.dataframe(
        pd.DataFrame(df_events),
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No security threats flagged in the current telemetry window. Application is clean.")


# ==============================================================================
# Live Server Telemetry Inspector
# ==============================================================================

st.markdown("---")
st.subheader("📜 Live Server Telemetry Log (Latest 100 Entries)")

if parsed_records:
    # Display the latest 100 records in reverse order
    recent_records = parsed_records[-100:]
    recent_records.reverse()

    log_rows = []
    for entry, raw in recent_records:
        inputs_summary = json.dumps(entry.get("inputs", {}), ensure_ascii=False)
        log_rows.append({
            "Timestamp": entry.get("timestamp", ""),
            "IP Address": entry.get("ip", ""),
            "Method": entry.get("method", ""),
            "Endpoint": entry.get("endpoint", ""),
            "Status": entry.get("status", ""),
            "Inputs Telemetry": inputs_summary
        })

    tab_table, tab_raw = st.tabs(["📊 Structured Telemetry Viewer", "📝 Raw JSON Lines Inspector"])

    with tab_table:
        st.dataframe(pd.DataFrame(log_rows), use_container_width=True, hide_index=True)

    with tab_raw:
        raw_text_block = "\n".join([raw for _, raw in recent_records])
        st.code(raw_text_block, language="json")
else:
    st.info("Telemetry stream is empty. Launch the application or run attack_simulator.py to generate traffic.")


# ==============================================================================
# Auto-Refresh Loop
# ==============================================================================

if auto_refresh_enabled and not st.session_state["is_triaging"]:
    time.sleep(5)
    st.rerun()
