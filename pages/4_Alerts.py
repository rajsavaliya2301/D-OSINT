"""Alert center page with filtering and lifecycle actions."""

from __future__ import annotations

from datetime import datetime

import streamlit as st

from modules.alerting import acknowledge_alert, escalate_alert, get_alert_stats, load_alerts, resolve_alert
from modules.exporter import export_csv, get_download_link

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
</style>
"""


def _apply_filters(alerts: list[dict], severity: str, status: str, start_date, end_date) -> list[dict]:
    """Filter alerts by severity, status, and date range."""
    output = []
    for alert in alerts:
        if severity != "ALL" and alert.get("severity") != severity:
            continue
        if status != "ALL" and alert.get("status") != status:
            continue
        try:
            ts = datetime.fromisoformat(alert.get("timestamp", "")).date()
            if ts < start_date or ts > end_date:
                continue
        except Exception:
            pass
        output.append(alert)
    output.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return output


def render() -> None:
    """Render alert center operations page."""
    st.set_page_config(page_title="D-OSINT | Alert Center", layout="wide")
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)
    st.markdown("<h3 style='color:#00ff41'>[ ALERT CENTER - REAL-TIME THREAT NOTIFICATIONS ]</h3>", unsafe_allow_html=True)

    alerts = load_alerts()

    c1, c2, c3, c4 = st.columns(4)
    severity_filter = c1.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    status_filter = c2.selectbox("Status", ["ALL", "NEW", "ACKNOWLEDGED", "ESCALATED", "RESOLVED"])
    start = c3.date_input("Start date", value=datetime.utcnow().date())
    end = c4.date_input("End date", value=datetime.utcnow().date())
    if st.button("[FILTER]"):
        st.session_state["alerts_filtered"] = _apply_filters(alerts, severity_filter, status_filter, start, end)

    filtered = st.session_state.get("alerts_filtered", _apply_filters(alerts, severity_filter, status_filter, start, end))

    stats = get_alert_stats(filtered)
    cols = st.columns(5)
    cols[0].metric("TOTAL", stats.get("total", 0))
    cols[1].metric("NEW", stats.get("new", 0))
    cols[2].metric("CRITICAL", stats.get("critical", 0))
    cols[3].metric("ESCALATED", stats.get("escalated", 0))
    cols[4].metric("RESOLVED", stats.get("resolved", 0))

    limit = st.session_state.get("alert_limit", 20)
    for alert in filtered[:limit]:
        color = alert.get("severity_color", "#555")
        score = int(alert.get("threat_score", 0))
        src = str(alert.get("source_url", ""))[:90]
        st.markdown(
            f"<div style='border-left:4px solid {color};padding:10px;margin:8px 0;background:#111'>"
            f"[{alert.get('severity')}] [{alert.get('status')}] | {alert.get('timestamp')} | {alert.get('alert_id')}<br>"
            f"QUERY: {alert.get('query')}<br>SOURCE: {src}<br>"
            f"MATCHED: {', '.join(alert.get('matched_keywords', []))}<br>"
            f"INTENT: {alert.get('intent')}<br>THREAT SCORE: {score}/100"
            f"<div style='height:6px;background:#222;margin-top:6px'><div style='width:{score}%;height:6px;background:{color}'></div></div>"
            f"</div>",
            unsafe_allow_html=True,
        )
        a, b, c, d = st.columns(4)
        if a.button(f"[ACK] {alert.get('alert_id')}"):
            acknowledge_alert(alert.get("alert_id", ""))
            st.rerun()
        if b.button(f"[ESCALATE] {alert.get('alert_id')}"):
            escalate_alert(alert.get("alert_id", ""), notes="Escalated from Alert Center")
            st.rerun()
        if c.button(f"[RESOLVE] {alert.get('alert_id')}"):
            resolve_alert(alert.get("alert_id", ""))
            st.rerun()
        if d.button(f"[DETAILS] {alert.get('alert_id')}"):
            st.json(alert)

    if len(filtered) > limit and st.button("[LOAD MORE]"):
        st.session_state["alert_limit"] = limit + 20
        st.rerun()

    if st.button("[EXPORT ALL ALERTS AS CSV]"):
        csv_path = export_csv(filtered)
        st.markdown(get_download_link(csv_path, "DOWNLOAD ALERT CSV", "text/csv"), unsafe_allow_html=True)


render()
