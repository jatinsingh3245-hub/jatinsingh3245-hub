import json
from pathlib import Path
import pandas as pd
import streamlit as st

from soc_engine import correlate_events, summarize_alert, load_events, save_decision

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
EVENTS_FILE = DATA_DIR / "events.json"
AUDIT_FILE = DATA_DIR / "audit.json"

st.set_page_config(page_title="AI-Powered SOC Analyst", page_icon="🛡️", layout="wide")
st.title("🛡️ AI-Powered SOC Analyst")
st.caption("Educational SOC prototype • Sample security events • Analyst-in-the-loop")

st.info(
    "This demo uses synthetic/sample events. It does not connect to a live Wazuh "
    "manager, Suricata sensor, SIEM, or production environment."
)

events = load_events(EVENTS_FILE)
if not events:
    st.error("No events found. Check data/events.json.")
    st.stop()

clusters = correlate_events(events)
flat_rows = []
for cluster in clusters:
    for event in cluster["events"]:
        flat_rows.append({
            "Cluster": cluster["cluster_id"],
            "Time": event.get("timestamp", ""),
            "Source IP": event.get("src_ip", "unknown"),
            "Destination": event.get("dest", "unknown"),
            "Source": event.get("source", "unknown"),
            "Event": event.get("event_type", "unknown"),
            "Severity": event.get("severity", "unknown"),
            "Risk": cluster["risk_score"],
        })

df = pd.DataFrame(flat_rows)
c1, c2, c3, c4 = st.columns(4)
c1.metric("Events", len(events))
c2.metric("Correlated groups", len(clusters))
c3.metric("High-risk groups", sum(1 for x in clusters if x["risk_score"] >= 70))
c4.metric("Unique source IPs", df["Source IP"].nunique())

st.subheader("Event overview")
severity_options = sorted(df["Severity"].dropna().unique().tolist())
selected_severities = st.multiselect("Filter by severity", severity_options, default=severity_options)
filtered = df[df["Severity"].isin(selected_severities)]
st.dataframe(filtered, use_container_width=True, hide_index=True)

st.subheader("Correlated alert groups")
for cluster in sorted(clusters, key=lambda x: x["risk_score"], reverse=True):
    with st.expander(
        f'{cluster["cluster_id"]} • Risk {cluster["risk_score"]}/100 • '
        f'{cluster["event_count"]} events • {cluster["source_ip"]}'
    ):
        st.write(cluster["summary"])
        st.write(f'**Time window:** {cluster["first_seen"]} → {cluster["last_seen"]}')
        st.write(f'**Affected destinations:** {", ".join(cluster["destinations"])}')
        st.dataframe(pd.DataFrame(cluster["events"]), use_container_width=True, hide_index=True)

        left, right = st.columns(2)
        with left:
            if st.button("Approve for investigation", key=f'approve_{cluster["cluster_id"]}'):
                save_decision(AUDIT_FILE, cluster["cluster_id"], "approved")
                st.success("Decision recorded in audit log.")
        with right:
            if st.button("Reject / false positive", key=f'reject_{cluster["cluster_id"]}'):
                save_decision(AUDIT_FILE, cluster["cluster_id"], "rejected")
                st.warning("Decision recorded in audit log.")

st.subheader("Analyst summary")
selected_cluster_id = st.selectbox("Choose a group", [x["cluster_id"] for x in clusters])
selected_cluster = next(x for x in clusters if x["cluster_id"] == selected_cluster_id)
st.write(summarize_alert(selected_cluster))

st.subheader("Decision audit trail")
try:
    audit = json.loads(AUDIT_FILE.read_text(encoding="utf-8")) if AUDIT_FILE.exists() else []
except json.JSONDecodeError:
    audit = []
if audit:
    st.dataframe(pd.DataFrame(audit), use_container_width=True, hide_index=True)
else:
    st.caption("No analyst decisions recorded yet.")

st.caption("Risk scores and summaries are deterministic demo logic, not a validated detection model.")
