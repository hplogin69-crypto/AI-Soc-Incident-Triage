"""
JECRC SOC Console - Main Entry Point (dashboard.py)
Multi-module Security Operations Center (SOC) Console.
Student / Academic Demo Project.

Features:
- Streamlit st.navigation / st.Page multi-page architecture
- Dark-theme high-contrast SOC styling (#0B0F19 base, #111827 panels, #1F2937 borders)
- JetBrains Mono typography for forensic telemetry, timestamps, IPs, and MITRE IDs
- Non-blocking st.fragment live telemetry refresh
- Target Portal Online/Offline health checker (1s timeout)
"""

import os
import time
from pathlib import Path
import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

LOG_FILE = Path(__file__).resolve().parent / "logs" / "live_server.log"
TARGET_PORTAL_URL = "http://127.0.0.1:5000/"

# Page Config
st.set_page_config(
    page_title="JECRC SOC Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Dark SOC High-Contrast Theme & JetBrains Mono Font Injection
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

    html, body, [class*="st-"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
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
# Streamlit st.navigation Multi-Page Definition
# ==============================================================================

threat_monitor_page = st.Page(
    "modules/threat_monitor.py",
    title="Live Threat Monitor",
    icon="🛡️",
    default=True
)

pg = st.navigation([threat_monitor_page])
pg.run()
