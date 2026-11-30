"""
JECRC SOC Console - Live Threat Monitor (modules/threat_monitor.py)
Real-time security telemetry monitoring, dark-theme Plotly visualizations,
rule-based threat detection with MITRE ATT&CK mapping, and Gemini AI triage.
Labeled as a student/demo project.
"""

import os
import json
import time
from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from dotenv import load_dotenv

# Import analysis, AI triage, and report generation engines
from log_analyzer import read_logs_from_file, analyze_logs
from ai_triage import run_ai_triage
from report_generator import generate_pdf_report

load_dotenv()

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "live_server.log"

# Define Dark Theme Palette
DARK_BG = "#0B0F19"
PANEL_BG = "#111827"
BORDER_COLOR = "#1F2937"
COLOR_CRIT = "#EF4444"
COLOR_HIGH = "#F97316"
COLOR_MED = "#EAB308"
COLOR_SAFE = "#06B6D4"


# ==============================================================================
# Isolated Telemetry & Charts Fragment (Non-blocking auto-refresh)
# ==============================================================================

# Determines refresh interval based on sidebar toggle state
refresh_interval = 5 if st.session_state.get("auto_refresh", False) and not st.session_state.get("is_triaging", False) else None

@st.fragment(run_every=refresh_interval)
def render_live_telemetry_fragment():
    """Renders the live telemetry KPIs, charts, and event tables with isolated auto-refresh."""
    parsed_records = read_logs_from_file(LOG_FILE)
    total_requests = len(parsed_records)

    flagged_events = analyze_logs(parsed_records)
    total_flagged = len(flagged_events)

    # Compute vector breakdowns
    compromise_count = sum(1 for e in flagged_events if "Account Compromise" in e.get("type", ""))
    brute_force_count = sum(1 for e in flagged_events if "Brute Force" in e.get("type", ""))
    sqli_count = sum(1 for e in flagged_events if "SQL Injection" in e.get("type", ""))
    xss_count = sum(1 for e in flagged_events if "Cross-Site Scripting" in e.get("type", ""))
    probing_count = sum(1 for e in flagged_events if "Probing" in e.get("type", ""))

    # Active Threat Alert Banner
    if total_flagged > 0:
        threat_breakdown = []
        if compromise_count:
            threat_breakdown.append(f"{compromise_count} Compromise (T1078)")
        if brute_force_count:
            threat_breakdown.append(f"{brute_force_count} Brute Force (T1110)")
        if sqli_count:
            threat_breakdown.append(f"{sqli_count} SQLi (T1190)")
        if xss_count:
            threat_breakdown.append(f"{xss_count} XSS (T1190)")
        if probing_count:
            threat_breakdown.append(f"{probing_count} Probing (T1595)")

        st.error(
            f"🚨 **ACTIVE INCIDENT ALERT:** {total_flagged} malicious events flagged across vectors: "
            f"{' | '.join(threat_breakdown)}. Immediate triage recommended."
        )
    elif total_requests > 0:
        st.success("🟢 **NETWORK TELEMETRY NORMAL:** Benign traffic observed across all endpoints. Zero threats detected.")

    # KPI Metric Cards
    col1, col2, col3, col4, col5, col6, col7 = st.columns(7)
    with col1:
        st.metric(label="Total Requests", value=total_requests)
    with col2:
        st.metric(label="Flagged Threats", value=total_flagged, delta=f"{total_flagged} alerts" if total_flagged else "0 alerts", delta_color="inverse")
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

    # --------------------------------------------------------------------------
    # Dark-Theme Plotly Visualizations Row
    # --------------------------------------------------------------------------
    chart_col1, chart_col2 = st.columns([1, 1])

    with chart_col1:
        st.markdown("##### 📊 Threat Vector Distribution")
        if flagged_events:
            vector_counts = {}
            for ev in flagged_events:
                label = f"{ev.get('type')} [{ev.get('mitre_id')}]"
                vector_counts[label] = vector_counts.get(label, 0) + 1

            df_vectors = pd.DataFrame({
                "Threat Vector": list(vector_counts.keys()),
                "Count": list(vector_counts.values())
            })

            fig_donut = px.pie(
                df_vectors,
                names="Threat Vector",
                values="Count",
                hole=0.55,
                color_discrete_sequence=[COLOR_CRIT, COLOR_HIGH, COLOR_MED, COLOR_SAFE, "#A855F7"]
            )
            fig_donut.update_layout(
                paper_bgcolor=PANEL_BG,
                plot_bgcolor=PANEL_BG,
                font=dict(color="#D1D5DB", family="JetBrains Mono"),
                margin=dict(t=20, b=20, l=20, r=20),
                legend=dict(orientation="h", yanchor="bottom", y=-0.3, xanchor="center", x=0.5),
                height=280
            )
            st.plotly_chart(fig_donut, use_container_width=True)
        else:
            st.info("No threat data available for distribution chart.")

    with chart_col2:
        st.markdown("##### ⏱️ Threat Incident Timeline")
        if flagged_events:
            df_timeline = pd.DataFrame([
                {
                    "Timestamp": ev.get("timestamp"),
                    "Threat": ev.get("type"),
                    "IP": ev.get("ip"),
                    "Count": 1
                }
                for ev in flagged_events if ev.get("timestamp")
            ])
            if not df_timeline.empty:
                df_timeline["Time"] = pd.to_datetime(df_timeline["Timestamp"], errors="coerce")
                df_timeline = df_timeline.dropna(subset=["Time"]).sort_values("Time")

                fig_timeline = px.scatter(
                    df_timeline,
                    x="Time",
                    y="Threat",
                    color="Threat",
                    size_max=12,
                    hover_data=["IP", "Timestamp"],
                    color_discrete_sequence=[COLOR_CRIT, COLOR_HIGH, COLOR_MED, COLOR_SAFE, "#A855F7"]
                )
                fig_timeline.update_layout(
                    paper_bgcolor=PANEL_BG,
                    plot_bgcolor=PANEL_BG,
                    font=dict(color="#D1D5DB", family="JetBrains Mono"),
                    margin=dict(t=20, b=20, l=20, r=20),
                    xaxis=dict(showgrid=True, gridcolor="#1F2937", zeroline=False),
                    yaxis=dict(showgrid=True, gridcolor="#1F2937", zeroline=False),
                    showlegend=False,
                    height=280
                )
                st.plotly_chart(fig_timeline, use_container_width=True)
            else:
                st.info("Timestamp parsing pending for timeline.")
        else:
            st.info("No threat events recorded for timeline.")

    # --------------------------------------------------------------------------
    # Flagged Threat Events Table
    # --------------------------------------------------------------------------
    st.markdown("---")
    st.markdown("##### 🚨 Flagged Security Incidents")

    if flagged_events:
        f_col1, f_col2 = st.columns([2, 1])
        with f_col1:
            types_available = ["All Threat Types"] + sorted(list({e["type"] for e in flagged_events}))
            selected_type = st.selectbox("Filter by Classification:", types_available, key="threat_filter_type")
        with f_col2:
            ips_available = ["All Origin IPs"] + sorted(list({e["ip"] for e in flagged_events}))
            selected_ip = st.selectbox("Filter by Attacker IP:", ips_available, key="threat_filter_ip")

        filtered = flagged_events
        if selected_type != "All Threat Types":
            filtered = [e for e in filtered if e["type"] == selected_type]
        if selected_ip != "All Origin IPs":
            filtered = [e for e in filtered if e["ip"] == selected_ip]

        df_display = []
        for ev in reversed(filtered):
            df_display.append({
                "MITRE ATT&CK": ev.get("mitre_id", ""),
                "Classification": ev.get("type", ""),
                "Severity": ev.get("severity", "High"),
                "Attacker IP": ev.get("ip", ""),
                "Timestamp": ev.get("timestamp", ""),
                "Method": ev.get("method", ""),
                "Target Endpoint": ev.get("endpoint", ""),
                "Status": ev.get("status", ""),
                "Evidence": ev.get("details", "")
            })

        st.dataframe(
            pd.DataFrame(df_display),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No active threat incidents in the current monitoring window.")

    # --------------------------------------------------------------------------
    # Live Server Telemetry Log
    # --------------------------------------------------------------------------
    st.markdown("---")
    st.markdown("##### 📜 Live Server Telemetry Log (Latest 100 Entries)")

    if parsed_records:
        recent = parsed_records[-100:]
        recent.reverse()

        log_rows = []
        for entry, raw in recent:
            inputs_summary = json.dumps(entry.get("inputs", {}), ensure_ascii=False)
            log_rows.append({
                "Timestamp": entry.get("timestamp", ""),
                "IP Address": entry.get("ip", ""),
                "Method": entry.get("method", ""),
                "Endpoint": entry.get("endpoint", ""),
                "Status": entry.get("status", ""),
                "Blocked": entry.get("blocked", False),
                "Inputs Telemetry": inputs_summary
            })

        tab_grid, tab_raw = st.tabs(["📊 Structured Telemetry Stream", "📝 Raw JSON Lines Viewer"])
        with tab_grid:
            st.dataframe(pd.DataFrame(log_rows), use_container_width=True, hide_index=True)
        with tab_raw:
            raw_text = "\n".join([raw for _, raw in recent])
            st.code(raw_text, language="json")
    else:
        st.info("Telemetry stream is currently empty. Start app.py and dispatch attack_simulator.py to view live logs.")


# ==============================================================================
# Page Header & AI Triage Section
# ==============================================================================

def render_threat_monitor_page():
    """Main page entry point for Live Threat Monitor."""
    st.title("🛡️ Live Threat Monitor")
    st.caption("JECRC SOC Console • Student Demonstration Platform • Academic Lab • Target: JECRC University Admission Portal")

    # Render the auto-refreshing fragment
    render_live_telemetry_fragment()

    # --------------------------------------------------------------------------
    # Incident Triage & AI Root Cause Analysis Section (Preserved in Session State)
    # --------------------------------------------------------------------------
    st.markdown("---")
    st.markdown("##### 🤖 Automated Incident Triage & Forensic Root Cause Analysis")
    st.caption("Analyze flagged security telemetry with Google Gemini (or deterministic offline fallback).")

    # Read current flagged events for triage
    current_records = read_logs_from_file(LOG_FILE)
    current_flagged = analyze_logs(current_records)

    col_btn, col_info = st.columns([1, 2])
    with col_btn:
        run_triage_btn = st.button("🚀 Run AI Incident Triage", type="primary", use_container_width=True, disabled=len(current_flagged) == 0)

    if run_triage_btn:
        st.session_state["is_triaging"] = True
        with st.spinner("Analyzing telemetry stream and generating forensic RCA report..."):
            report_text, is_ai, status_msg = run_ai_triage(current_flagged)

            # Persist in session state
            st.session_state["ai_report_text"] = report_text
            st.session_state["ai_report_source"] = "Gemini 3.5 Flash" if is_ai else "Deterministic Rule-Based Fallback Engine"

            # Generate 1-Page PDF
            pdf_bytes = generate_pdf_report(
                flagged_events=current_flagged,
                triage_text=report_text,
                target_name="JECRC University Admission Portal",
                generated_by=f"AI Incident Triage ({st.session_state['ai_report_source']})"
            )
            st.session_state["pdf_report_bytes"] = pdf_bytes
            st.session_state["is_triaging"] = False
            st.rerun()

    # Render Report from session state
    if st.session_state.get("ai_report_text"):
        st.markdown("<br>", unsafe_allow_html=True)
        rep_col1, rep_col2 = st.columns([3, 1])
        with rep_col1:
            st.markdown(f"**Forensic Incident Report** (`Engine: {st.session_state.get('ai_report_source')}`)")
        with rep_col2:
            if st.session_state.get("pdf_report_bytes"):
                st.download_button(
                    label="📥 Download 1-Page PDF Report",
                    data=st.session_state["pdf_report_bytes"],
                    file_name=f"Incident_Triage_RCA_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                    mime="application/pdf",
                    type="primary",
                    use_container_width=True
                )

        with st.container(border=True):
            st.markdown(st.session_state["ai_report_text"])


# Execute if loaded by navigation
render_threat_monitor_page()
