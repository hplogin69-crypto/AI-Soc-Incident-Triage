"""
JECRC SOC Console - Analyst Tools & Scorecard (modules/analyst_tools.py)
Detection scorecards, MTTD/MTTR analytics, hash IOC verification, and DNS lookup.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import streamlit as st

st.title("🔬 Analyst Tools & Detection Scorecard")
st.caption("JECRC SOC Console • MTTD/MTTR Metrics, Hash Verifier & DNS Intelligence • Academic Lab")

st.info("ℹ️ **Analyst Tools (Phase 7):** Provides precision/recall scorecard against ground truth attacks, MTTD/MTTR metrics, file hash checker with EICAR support, and live DNS query resolver.")

st.markdown("""
### 🧰 Planned Analyst Utilities:
1. **Detection Scorecard:** Real-time Precision / Recall evaluation comparing simulated attacks against flagged alerts.
2. **MTTD / MTTR Metrics:** Mean Time to Detect and Mean Time to Respond latency calculations.
3. **IOC Hash Verifier:** Computes SHA256 hashes locally with VirusTotal API and known malware signatures (EICAR).
4. **DNS Intelligence Resolver:** Query A, AAAA, MX, NS, and TXT records for attacker domains.
""")
