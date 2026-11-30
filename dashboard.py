"""
JECRC SOC Console - Main Entry Point (dashboard.py)
Multi-module Security Operations Center (SOC) Console.
Student / Academic Demo Project.

Features:
- Streamlit st.navigation / st.Page multi-page architecture
- Dark-theme high-contrast SOC styling (#0B0F19 base, #111827 panels, #1F2937 borders)
- Material Symbols icon font protection & chat-style floating sidebar toggle
- Unified single fixed top application bar (Gemini Style) with clean branding
- JetBrains Mono typography for forensic telemetry, timestamps, IPs, and MITRE IDs
- Non-blocking st.fragment live telemetry refresh
- Target Portal Online/Offline health checker (1s timeout)
"""

import os
import time
import base64
from pathlib import Path
import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

LOG_FILE = Path(__file__).resolve().parent / "logs" / "live_server.log"
LOGO_FILE = Path(__file__).resolve().parent / "static" / "images" / "jecrc_logo.png"
TARGET_PORTAL_URL = "http://127.0.0.1:5000/"

# Page Config
st.set_page_config(
    page_title="JECRC SOC Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Base64 encoded logo for persistent top application bar
base64_logo_src = ""
if LOGO_FILE.exists():
    try:
        base64_logo_src = f"data:image/png;base64,{base64.b64encode(LOGO_FILE.read_bytes()).decode('utf-8')}"
    except Exception:
        base64_logo_src = ""

# Dark SOC High-Contrast Theme, JetBrains Mono, & Material Symbols Protection
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Material+Symbols+Rounded:opsz,wght,FILL,GRAD@20..48,100..700,0..1,-50..200&display=swap');

    /* Base Typography */
    html, body, .stApp {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    div, p, label, input, select, textarea {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    /* Hide default Streamlit Deploy button, decoration line, and toolbar clutter */
    .stDeployButton,
    [data-testid="stToolbar"],
    [data-testid="stDecoration"] {
        display: none !important;
    }

    /* Make default Streamlit header bar transparent and non-interfering */
    header[data-testid="stHeader"] {
        background-color: transparent !important;
        pointer-events: none !important;
        height: 0 !important;
        padding: 0 !important;
        z-index: 100 !important;
    }

    /* Page container breathing room beneath the fixed top navbar */
    div.block-container {
        padding-top: 4.8rem !important;
        padding-bottom: 2rem !important;
        max-width: 96% !important;
    }

    /* Unified Fixed Top Application Bar (Single Clean Header - Gemini Style) */
    .soc-top-bar {
        position: fixed;
        top: 0;
        left: 0;
        right: 0;
        height: 48px;
        background-color: #0E1626;
        border-bottom: 1px solid #1F2937;
        z-index: 999980;
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-left: 64px;
        padding-right: 24px;
        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.4);
    }

    .soc-top-bar-left {
        display: flex;
        align-items: center;
        gap: 12px;
    }

    .soc-top-bar-logo {
        height: 26px;
        width: 26px;
        border-radius: 4px;
        object-fit: cover;
        border: 1px solid #374151;
    }

    .soc-top-bar-title {
        font-size: 1.1rem;
        font-weight: 700;
        color: #F9FAFB;
        letter-spacing: -0.01em;
        font-family: 'Inter', sans-serif;
    }

    .soc-top-bar-badge {
        background: rgba(6, 182, 212, 0.12);
        color: #38BDF8;
        border: 1px solid rgba(56, 189, 248, 0.3);
        border-radius: 12px;
        font-size: 0.70rem;
        font-weight: 600;
        padding: 2px 8px;
        font-family: 'JetBrains Mono', monospace;
    }

    .soc-top-bar-right {
        display: flex;
        align-items: center;
        gap: 12px;
        font-size: 0.80rem;
        color: #9CA3AF;
        font-family: 'JetBrains Mono', monospace;
    }

    /* CRITICAL FIX: Explicitly protect Google Material Symbols from font-family override */
    .material-symbols-rounded,
    .material-symbols-outlined,
    .material-icons,
    [data-testid="stIconMaterial"],
    [data-testid="stSidebarCollapseButton"] span,
    [data-testid="stSidebarCollapsedControl"] span,
    [data-testid="collapsedControl"] span {
        font-family: 'Material Symbols Rounded', 'Material Symbols Outlined', 'Material Icons' !important;
        font-feature-settings: 'liga' 1 !important;
        -webkit-font-feature-settings: 'liga' !important;
        text-rendering: optimizeLegibility !important;
        font-style: normal !important;
        font-weight: 400 !important;
        line-height: 1 !important;
        letter-spacing: normal !important;
        text-transform: none !important;
        display: inline-block !important;
        white-space: nowrap !important;
        word-wrap: normal !important;
        direction: ltr !important;
        -webkit-font-smoothing: antialiased !important;
    }

    /* Monospace for IPs, timestamps, code, metrics, tables, and raw logs */
    code, pre, .mono-font, [data-testid="stDataFrame"] {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Main background & Panel styling */
    .stApp {
        background-color: #0B0F19;
        color: #F3F4F6;
    }

    [data-testid="stSidebar"] {
        background-color: #0E1626;
        border-right: 1px solid #1F2937;
    }

    /* Modern Chat-Style Floating Sidebar Toggle Button */
    [data-testid="stSidebarCollapsedControl"],
    [data-testid="collapsedControl"] {
        position: fixed !important;
        top: 8px !important;
        left: 14px !important;
        z-index: 999999 !important;
        pointer-events: auto !important;
    }

    [data-testid="stSidebarCollapsedControl"] button,
    [data-testid="collapsedControl"] button {
        background-color: #111827 !important;
        border: 1px solid #374151 !important;
        border-radius: 8px !important;
        color: #38BDF8 !important;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.4) !important;
        padding: 4px 8px !important;
        height: 32px !important;
        cursor: pointer !important;
        transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1) !important;
    }

    [data-testid="stSidebarCollapsedControl"] button:hover,
    [data-testid="collapsedControl"] button:hover {
        background-color: #1F2937 !important;
        border-color: #06B6D4 !important;
        color: #67E8F9 !important;
        box-shadow: 0 4px 16px rgba(6, 182, 212, 0.4) !important;
        transform: scale(1.05);
    }

    [data-testid="stSidebarCollapseButton"] button {
        background-color: #111827 !important;
        border: 1px solid #1F2937 !important;
        border-radius: 6px !important;
        color: #9CA3AF !important;
        transition: all 0.2s ease !important;
    }
    [data-testid="stSidebarCollapseButton"] button:hover {
        background-color: #1F2937 !important;
        border-color: #374151 !important;
        color: #F3F4F6 !important;
    }

    /* Panel Card Styles */
    .soc-card {
        background-color: #111827;
        border: 1px solid #1F2937;
        border-radius: 8px;
        padding: 16px;
        margin-bottom: 12px;
    }

    /* Streamlit Metric Container Styling */
    [data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #1F2937;
        border-radius: 6px;
        padding: 10px 14px;
    }

    /* Status Badges */
    .badge-crit {
        background-color: #7F1D1D;
        color: #FECACA;
        border: 1px solid #EF4444;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        font-weight: 600;
    }
    .badge-high {
        background-color: #7C2D12;
        color: #FFEDD5;
        border: 1px solid #F97316;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        font-weight: 600;
    }
    .badge-med {
        background-color: #713F12;
        color: #FEF9C3;
        border: 1px solid #EAB308;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        font-weight: 600;
    }
    .badge-info {
        background-color: #164E63;
        color: #CFFAFE;
        border: 1px solid #06B6D4;
        padding: 2px 8px;
        border-radius: 4px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        font-weight: 600;
    }
</style>
""", unsafe_allow_html=True)


# ==============================================================================
# Global Session State Preservation
# ==============================================================================

if "ai_report_text" not in st.session_state:
    st.session_state["ai_report_text"] = None

if "ai_report_source" not in st.session_state:
    st.session_state["ai_report_source"] = None

if "pdf_report_bytes" not in st.session_state:
    st.session_state["pdf_report_bytes"] = None

if "is_triaging" not in st.session_state:
    st.session_state["is_triaging"] = False

if "auto_refresh" not in st.session_state:
    st.session_state["auto_refresh"] = False

if "confirm_clear" not in st.session_state:
    st.session_state["confirm_clear"] = False

if "playbook_progress" not in st.session_state:
    st.session_state["playbook_progress"] = {}

if "selected_incident" not in st.session_state:
    st.session_state["selected_incident"] = None

if "shift_notes" not in st.session_state:
    st.session_state["shift_notes"] = ""


# ==============================================================================
# Helper: Check Portal Online Health (1-second timeout)
# ==============================================================================

def check_portal_health() -> bool:
    """Checks whether the target Flask portal at localhost:5000 is reachable."""
    try:
        r = requests.get(TARGET_PORTAL_URL, timeout=1.0)
        return r.status_code == 200
    except Exception:
        return False


# ==============================================================================
# Sidebar: JECRC SOC Console Header, Health Badge, and Global Controls
# ==============================================================================

with st.sidebar:
    st.markdown("## 🛡️ JECRC SOC Console")
    st.caption("Student Demonstration Project & Academic Lab")

    # Live Health Check Badge
    portal_is_online = check_portal_health()
    if portal_is_online:
        st.success("🟢 Target Portal Online (Port 5000)")
    else:
        st.error("🔴 Target Portal Offline (Port 5000)")

    st.markdown(f"**Target:** `JECRC University Portal`")
    st.markdown(f"**Telemetry Log:** `{LOG_FILE.name}`")

    st.divider()

    # Manual Refresh
    if st.button("🔄 Refresh Telemetry Logs", use_container_width=True):
        st.rerun()

    # Auto-Refresh Toggle (OFF by default)
    auto_refresh_val = st.toggle(
        "⏱️ Live Auto-Refresh (5s)",
        value=st.session_state.get("auto_refresh", False),
        disabled=st.session_state.get("is_triaging", False)
    )
    if auto_refresh_val != st.session_state.get("auto_refresh", False):
        st.session_state["auto_refresh"] = auto_refresh_val
        st.rerun()

    st.divider()

    # Clear Logs Action with Two-Step Confirmation
    st.markdown("##### 🗑️ Telemetry Reset")
    if not st.session_state["confirm_clear"]:
        if st.button("Clear Telemetry Logs", type="secondary", use_container_width=True):
            st.session_state["confirm_clear"] = True
            st.rerun()
    else:
        st.warning("Confirm resetting live_server.log?")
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
                    st.success("Logs reset.")
                    time.sleep(0.4)
                    st.rerun()
                except Exception as e:
                    st.error(f"Error resetting logs: {e}")
        with col_c2:
            if st.button("Cancel", use_container_width=True):
                st.session_state["confirm_clear"] = False
                st.rerun()

    st.divider()
    st.caption("JECRC SOC Console v2.0 • Academic Build")


# ==============================================================================
# Persistent Unified Top Application Bar (Single Clean Header - Gemini Style)
# ==============================================================================

logo_html = f'<img src="{base64_logo_src}" class="soc-top-bar-logo" alt="JECRC Logo" />' if base64_logo_src else '🛡️'

st.markdown(f"""
<div class="soc-top-bar">
    <div class="soc-top-bar-left">
        {logo_html}
        <span class="soc-top-bar-title">JECRC SOC Console</span>
        <span class="soc-top-bar-badge">Student Demo Lab</span>
    </div>
    <div class="soc-top-bar-right">
        <span>📍 Jaipur, India</span>
        <span>•</span>
        <span>Target: JECRC Admission Portal</span>
    </div>
</div>
""", unsafe_allow_html=True)


# ==============================================================================
# Streamlit st.navigation Multi-Page Definition
# ==============================================================================

threat_monitor_page = st.Page(
    "modules/threat_monitor.py",
    title="Live Threat Monitor",
    icon="🛡️",
    default=True
)

active_response_page = st.Page(
    "modules/active_response.py",
    title="Active Response (SOAR)",
    icon="⚡"
)

incident_workspace_page = st.Page(
    "modules/incident_workspace.py",
    title="AI Incident Triage",
    icon="🤖"
)

playbooks_page = st.Page(
    "modules/playbooks.py",
    title="Incident Playbooks",
    icon="📋"
)

geo_threat_page = st.Page(
    "modules/geo_threat_map.py",
    title="Geo Threat Map",
    icon="🌐"
)

analyst_tools_page = st.Page(
    "modules/analyst_tools.py",
    title="Analyst Tools",
    icon="🔬"
)

pg = st.navigation({
    "Operations": [threat_monitor_page, active_response_page, incident_workspace_page],
    "Playbooks & Intelligence": [playbooks_page, geo_threat_page, analyst_tools_page]
})
pg.run()
