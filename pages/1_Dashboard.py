"""Threat dashboard page for operational overview."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

from config import DEMO_MODE
from modules.actor_profile import demo_mode as actor_demo_mode
from modules.actor_profile import load_all_profiles
from modules.alerting import acknowledge_alert, escalate_alert, get_recent_alerts, load_alerts

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
div[data-testid='stMetric'] { border: 1px solid #222; padding: 8px; border-radius: 0; background: #111; }
</style>
"""


def _load_investigations() -> list[dict]:
    """Load saved investigation files from disk."""
    out: list[dict] = []
    root = Path("data/investigations")
    root.mkdir(parents=True, exist_ok=True)
    for path in sorted(root.glob("*.json")):
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            continue
    return out


def render() -> None:
    """Render dashboard page layout and widgets."""
    st.set_page_config(page_title="D-OSINT | Threat Dashboard", layout="wide")
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)
    st.markdown("<h3 style='text-align:center;color:#00ff41'>[ THREAT INTELLIGENCE DASHBOARD ]</h3>", unsafe_allow_html=True)

    alerts = load_alerts()
    profiles = actor_demo_mode() if DEMO_MODE else load_all_profiles()
    inv = _load_investigations()

    cols = st.columns(5)
    cols[0].metric("TOTAL ALERTS", len(alerts))
    cols[1].metric("CRITICAL", sum(1 for a in alerts if a.get("severity") == "CRITICAL"))
    cols[2].metric("HIGH", sum(1 for a in alerts if a.get("severity") == "HIGH"))
    cols[3].metric("ACTORS TRACKED", len(profiles))
    cols[4].metric("INVESTIGATIONS", len(inv))

    st.markdown("// ACTIVE ALERTS")
    for alert in get_recent_alerts(n=5):
        color = alert.get("severity_color", "#555555")
        source = str(alert.get("source_url", ""))[:80]
        st.markdown(
            f"<div style='border-left:4px solid {color};padding:8px;margin:6px 0;background:#121212'>"
            f"[{alert.get('severity','INFO')}] {alert.get('timestamp','')} | {alert.get('query','')}<br>"
            f"MATCHED: {', '.join(alert.get('matched_keywords', []))}<br>SRC: {source}<br>"
            f"STATUS: {alert.get('status','NEW')}</div>",
            unsafe_allow_html=True,
        )
        c1, c2 = st.columns(2)
        if c1.button(f"[ACK] {alert.get('alert_id')}"):
            acknowledge_alert(alert.get("alert_id", ""))
            st.rerun()
        if c2.button(f"[ESC] {alert.get('alert_id')}"):
            escalate_alert(alert.get("alert_id", ""), notes="Escalated from Dashboard")
            st.rerun()

    st.markdown("// TRACKED ACTORS")
    top_actors = sorted(profiles, key=lambda p: p.get("total_appearances", 0), reverse=True)[:5]
    actor_cols = st.columns(5)
    for idx, actor in enumerate(top_actors):
        alias = (actor.get("aliases") or ["UNKNOWN"])[0]
        actor_cols[idx].markdown(
            f"<div style='border:1px solid #1c1c1c;padding:8px;background:#111'>"
            f"<b style='color:#00ff41'>{alias}</b><br>{actor.get('threat_level','LOW')}<br>"
            f"APPEARANCES: {actor.get('total_appearances', 0)}<br>"
            f"LAST: {str(actor.get('last_seen',''))[:10]}</div>",
            unsafe_allow_html=True,
        )

    st.markdown("// KEYWORD FREQUENCY")
    keyword_counter: Counter[str] = Counter()
    for item in inv:
        for kw in item.get("watchlist_stats", {}).get("top_keywords", []):
            keyword_counter[kw] += 1
    top = keyword_counter.most_common(15)
    if top:
        kws = [k for k, _ in top]
        vals = [v for _, v in top]
        fig = go.Figure(go.Bar(x=vals, y=kws, orientation="h", marker_color="#00b4d8"))
        fig.update_layout(paper_bgcolor="#0a0a0a", plot_bgcolor="#0a0a0a", font={"color": "#cfcfcf"})
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No investigation keyword data yet.")

    st.markdown("// INVESTIGATION HISTORY")
    timeline_x: list[str] = []
    timeline_y: list[int] = []
    labels: list[str] = []
    for item in inv:
        timeline_x.append(item.get("timestamp", ""))
        ts = item.get("threat_scores", {})
        weighted = ts.get("CRITICAL", 0) * 4 + ts.get("HIGH", 0) * 3 + ts.get("MEDIUM", 0) * 2 + ts.get("LOW", 0)
        timeline_y.append(weighted)
        labels.append(item.get("query", ""))
    if timeline_x:
        fig2 = go.Figure(
            go.Scatter(x=timeline_x, y=timeline_y, mode="markers+lines", marker={"color": "#00ff41"}, text=labels)
        )
        fig2.update_layout(paper_bgcolor="#0a0a0a", plot_bgcolor="#0a0a0a", font={"color": "#cfcfcf"})
        st.plotly_chart(fig2, use_container_width=True)


render()
