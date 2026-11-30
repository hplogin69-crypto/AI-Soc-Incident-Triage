"""
JECRC SOC Console - AI Incident Triage & Correlation (modules/incident_workspace.py)
Automated incident correlation and Gemini AI root cause analysis.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import streamlit as st

st.title("🤖 AI Incident Triage & Correlation Workspace")
st.caption("JECRC SOC Console • Gemini Structured Root Cause Analysis (RCA) • Academic Lab")

st.info("ℹ️ **Incident Correlation & AI Triage (Phase 4):** Groups individual telemetry alerts into correlated multi-stage incidents (e.g. Probing -> Brute Force -> Account Compromise) and runs Gemini structured triage with executive PDF generation.")

st.markdown("""
### 🧠 Planned AI Triage Capabilities:
1. **Multi-Stage Incident Correlation:** Groups events by attacker IP within 10-minute windows (INC-001, INC-002...).
2. **Gemini Structured Output:** Strict JSON schema outputting incident types, severity, root cause, and remediation steps.
3. **Analyst Human-in-the-Loop:** Recommended block actions require analyst approval before triggering SOAR blocks.
4. **1-Page Executive PDF Export:** Single-page executive summary with word-wrapped evidence and risk scores.
""")
