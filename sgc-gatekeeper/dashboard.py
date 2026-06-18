import streamlit as st
import pandas as pd
import json

st.set_page_config(page_title="SGC-Gatekeeper Dashboard", layout="wide")

st.title("🛡️ SGC-Gatekeeper SOC Dashboard")

# LOAD DATA
def load_logs():
    data = []
    try:
        with open("compliance_audit.log", "r") as f:
            for line in f:
                data.append(json.loads(line))
    except FileNotFoundError:
        pass
    return pd.DataFrame(data)

df = load_logs()

if df.empty:
    st.warning("No scan data available yet.")
    st.stop()

# ======================
# 🔢 EXECUTIVE METRICS
# ======================

total_scans = len(df)
total_findings = df["findings_count"].sum()
critical_issues = df[df["risk_level"] == "HIGH"].shape[0]

col1, col2, col3 = st.columns(3)

col1.metric("Total Scans", total_scans)
col2.metric("Total Findings", total_findings)
col3.metric("High Risk Incidents", critical_issues)

# ======================
# 📈 RISK TREND
# ======================

st.subheader("📈 Risk Trend Over Time")
df["timestamp"] = pd.to_datetime(df["timestamp"])
trend = df.groupby(df["timestamp"].dt.hour)["findings_count"].sum()

st.line_chart(trend)

# ======================
# 📊 DORA DISTRIBUTION
# ======================

st.subheader("📊 DORA Pillar Distribution")

all_pillars = []

for entry in df["dora_analysis"]:
    for item in entry:
        all_pillars.extend(item["dora_pillars"])

pillar_df = pd.DataFrame(all_pillars, columns=["pillar"])
pillar_counts = pillar_df["pillar"].value_counts()

st.bar_chart(pillar_counts)

# ======================
# 📋 INCIDENT TABLE
# ======================

st.subheader("📋 Recent Incidents")

display_data = []

for _, row in df.iterrows():
    for item in row["dora_analysis"]:
        display_data.append({
            "Time": row["timestamp"],
            "Repo": row["repository"],
            "Severity": item["severity"],
            "Issue": item["issue_type"],
            "DORA Pillars": ", ".join(item["dora_pillars"])
        })

table_df = pd.DataFrame(display_data)
st.dataframe(table_df, use_container_width=True)

# ======================
# 📘 DORA INFO PANEL
# ======================

st.subheader("📘 About DORA")

st.markdown("""
The Digital Operational Resilience Act (DORA) is a European Union regulation that ensures financial institutions maintain strong cybersecurity and operational resilience.

This dashboard maps detected vulnerabilities to DORA pillars:
- ICT Risk Management
- ICT Third-Party Risk
- Incident Management
- Resilience Testing
- Information Sharing
- Oversight of Third-Party Providers

SGC-Gatekeeper automates compliance monitoring by scanning every code change and generating audit-ready evidence.
""")

# ======================
# 🔗 LINKS
# ======================

st.subheader("🔗 Useful Links")

st.markdown("""
- [DORA Overview (EU)](https://digital-strategy.ec.europa.eu/en/policies/dora-regulation)
- [GitHub Repository](https://github.com)
""")