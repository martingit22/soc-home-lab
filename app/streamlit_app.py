"""
SOC Analyst Home Lab - Interactive Streamlit Dashboard

Defensive educational project. Run with:
  streamlit run app/streamlit_app.py
"""

import sys
from pathlib import Path

# Ensure src is on path when running via streamlit
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import streamlit as st
import pandas as pd

from soc_lab.config import DB_PATH, STATUS_NEW, STATUS_INVESTIGATING, STATUS_FALSE_POSITIVE, STATUS_CONFIRMED, STATUS_RESOLVED
from soc_lab.db import (
    init_db,
    db_session,
    get_all_alerts,
    get_alert_by_id,
    get_events_by_ids,
    update_alert_status,
    count_alerts_by_status,
    count_alerts_by_severity,
    get_all_events,
)
from soc_lab.engine import ingest_and_detect
from soc_lab.reports import generate_incident_report

st.set_page_config(
    page_title="SOC Analyst Home Lab",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

STATUS_OPTIONS = [
    STATUS_NEW,
    STATUS_INVESTIGATING,
    STATUS_FALSE_POSITIVE,
    STATUS_CONFIRMED,
    STATUS_RESOLVED,
]

SEVERITY_COLORS = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}


def ensure_data():
    """Load sample data if DB is empty."""
    init_db(DB_PATH)
    with db_session(DB_PATH) as conn:
        n = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
    if n == 0:
        with st.spinner("Loading sample logs and running detections..."):
            summary = ingest_and_detect(reset=True)
        st.success(
            f"Loaded {summary['events_loaded']} events → {summary['alerts_generated']} alerts"
        )


def page_overview():
    st.header("🛡️ SOC Overview")
    st.caption("Defensive security monitoring lab — sample Windows & Linux logs")

    with db_session(DB_PATH) as conn:
        by_status = count_alerts_by_status(conn)
        by_sev = count_alerts_by_severity(conn)
        total_events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
        total_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Events", total_events)
    c2.metric("Total Alerts", total_alerts)
    c3.metric("New / Open", by_status.get(STATUS_NEW, 0) + by_status.get(STATUS_INVESTIGATING, 0))
    c4.metric("Confirmed Incidents", by_status.get(STATUS_CONFIRMED, 0))

    st.subheader("Alerts by Severity")
    if by_sev:
        sev_df = pd.DataFrame(
            [{"Severity": k, "Count": v} for k, v in sorted(by_sev.items(), key=lambda x: -x[1])]
        )
        st.bar_chart(sev_df.set_index("Severity"))
    else:
        st.info("No alerts yet. Use the sidebar to reload sample data.")

    st.subheader("Alerts by Status")
    if by_status:
        st.dataframe(
            pd.DataFrame([{"Status": k, "Count": v} for k, v in by_status.items()]),
            use_container_width=True,
            hide_index=True,
        )


def page_alerts():
    st.header("🚨 Alerts")

    col_f1, col_f2 = st.columns(2)
    with col_f1:
        status_filter = st.selectbox("Filter by status", ["(all)"] + STATUS_OPTIONS)
    with col_f2:
        sev_filter = st.selectbox(
            "Filter by severity",
            ["(all)", "critical", "high", "medium", "low", "info"],
        )

    with db_session(DB_PATH) as conn:
        status = None if status_filter == "(all)" else status_filter
        severity = None if sev_filter == "(all)" else sev_filter
        rows = get_all_alerts(conn, status=status, severity=severity)

    if not rows:
        st.info("No alerts match the current filters.")
        return

    data = []
    for r in rows:
        data.append({
            "ID": r["id"],
            "Severity": f"{SEVERITY_COLORS.get(r['severity'], '')} {r['severity']}",
            "Title": r["title"],
            "Rule": r["rule_id"],
            "User": r["username"] or "",
            "Src IP": r["src_ip"] or "",
            "MITRE": r["mitre_techniques"] or "",
            "Status": r["status"],
            "Created": r["created_at"][:19] if r["created_at"] else "",
        })
    df = pd.DataFrame(data)
    st.dataframe(df, use_container_width=True, hide_index=True)

    st.caption("Select an alert ID on the Investigation page for details and actions.")


def page_investigate():
    st.header("🔍 Incident Investigation")

    with db_session(DB_PATH) as conn:
        all_alerts = get_all_alerts(conn)

    if not all_alerts:
        st.warning("No alerts available.")
        return

    options = {
        f"#{r['id']} [{r['severity']}] {r['title'][:60]}": r["id"]
        for r in all_alerts
    }
    choice = st.selectbox("Select alert", list(options.keys()))
    alert_id = options[choice]

    with db_session(DB_PATH) as conn:
        alert = get_alert_by_id(conn, alert_id)
        related_ids = [x for x in (alert["related_event_ids"] or "").split(",") if x]
        events = get_events_by_ids(conn, related_ids)

    st.subheader(alert["title"])
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Severity", alert["severity"].upper())
    m2.metric("Status", alert["status"])
    m3.metric("Rule", alert["rule_id"])
    m4.metric("MITRE", alert["mitre_techniques"] or "—")

    st.markdown("**Description**")
    st.write(alert["description"])

    st.markdown("**Context**")
    st.write(
        f"- Username: `{alert['username'] or 'N/A'}`  \n"
        f"- Host: `{alert['host'] or 'N/A'}`  \n"
        f"- Source IP: `{alert['src_ip'] or 'N/A'}`  \n"
        f"- Created: `{alert['created_at']}`"
    )

    st.subheader("Related Events Timeline")
    if events:
        ev_data = [{
            "Timestamp": e["timestamp"],
            "Source": e["source"],
            "Host": e["host"],
            "Type": e["event_type"],
            "User": e["username"] or "",
            "Src IP": e["src_ip"] or "",
            "Details": (e["details"] or "")[:120],
        } for e in events]
        st.dataframe(pd.DataFrame(ev_data), use_container_width=True, hide_index=True)
    else:
        st.info("No related events found.")

    st.subheader("Analyst Actions")
    new_status = st.selectbox(
        "Update status",
        STATUS_OPTIONS,
        index=STATUS_OPTIONS.index(alert["status"]) if alert["status"] in STATUS_OPTIONS else 0,
    )
    notes = st.text_area("Analyst notes", value=alert["analyst_notes"] or "")
    if st.button("Save status & notes", type="primary"):
        with db_session(DB_PATH) as conn:
            update_alert_status(conn, alert_id, new_status, notes)
        st.success(f"Alert #{alert_id} updated to **{new_status}**.")
        st.rerun()


def page_reports():
    st.header("📄 Incident Reports")

    with db_session(DB_PATH) as conn:
        alerts = get_all_alerts(conn)

    if not alerts:
        st.info("No alerts to report on.")
        return

    options = {
        f"#{r['id']} [{r['severity']}] {r['title'][:50]}": r["id"]
        for r in alerts
    }
    choice = st.selectbox("Select alert for report", list(options.keys()))
    alert_id = options[choice]

    if st.button("Generate report"):
        report = generate_incident_report(alert_id)
        st.markdown(report)
        st.download_button(
            label="Download report (.md)",
            data=report,
            file_name=f"incident_report_alert_{alert_id}.md",
            mime="text/markdown",
        )


def page_admin():
    st.header("⚙️ Data & Admin")
    st.write(
        "Reload synthetic Windows and Linux sample logs and re-run all detection rules. "
        "This resets the database."
    )
    if st.button("Reload sample data & re-detect", type="primary"):
        with st.spinner("Ingesting and detecting..."):
            summary = ingest_and_detect(reset=True)
        st.success("Done.")
        st.json(summary)

    st.subheader("Detection rules (purpose)")
    st.markdown(
        """
| Rule | Purpose | MITRE |
|------|---------|-------|
| **Repeated failed logins** | Surface brute-force / password-spray attempts | T1110 |
| **Unusual login activity** | Off-hours success, success after many failures | T1078, T1110 |
| **Suspicious account activity** | Account create, group add, password reset, sudo | T1136, T1098 |
"""
    )


def main():
    st.sidebar.title("SOC Home Lab")
    st.sidebar.caption("Defensive portfolio project")
    page = st.sidebar.radio(
        "Navigate",
        ["Overview", "Alerts", "Investigate", "Reports", "Admin"],
    )

    ensure_data()

    if page == "Overview":
        page_overview()
    elif page == "Alerts":
        page_alerts()
    elif page == "Investigate":
        page_investigate()
    elif page == "Reports":
        page_reports()
    else:
        page_admin()

    st.sidebar.markdown("---")
    st.sidebar.caption("Educational use only. No external systems are contacted.")


if __name__ == "__main__":
    main()
