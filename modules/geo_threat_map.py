"""
JECRC SOC Console - Geo Threat Map & Attack Globe (modules/geo_threat_map.py)
Geographic threat intelligence and 3D attack trajectory visualization.
Student Demonstration Project & Academic Lab - JECRC University.
"""

import streamlit as st

st.title("🌐 Geo Threat Map & 3D Attack Globe")
st.caption("JECRC SOC Console • IP Geolocation & 3D Orthographic Attack Globe • Academic Lab")

st.info("ℹ️ **Geo Threat Map (Phase 6):** Resolves attacker IPs using ip-api.com with local simulated test IP fallbacks and plots interactive 3D attack vectors converging on JECRC SOC Jaipur (26.7755° N, 75.8775° E).")

st.markdown("""
### 🌍 Planned Geo-Intelligence Capabilities:
1. **Interactive 3D Attack Globe:** Plotly orthographic globe with glowing attack vectors drawn from attacker locations to Jaipur, India.
2. **GeoIP Enrichment:** Country, City, ISP, ASN, and Security Indicators (Proxy / VPN / Hosting).
3. **Simulated Origin Fallback:** Realistic test mappings for Ashburn USA, Frankfurt Germany, Moscow Russia, Singapore, and Jaipur India.
""")
