"""Threat actor profile browser and network view."""

from __future__ import annotations

import streamlit as st

from config import DEMO_MODE
from modules.actor_profile import demo_mode as actor_demo_mode
from modules.actor_profile import get_profile_summary, load_all_profiles, save_profile
from modules.graph_builder import build_actor_url_graph, render_plotly_graph

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
</style>
"""


def render() -> None:
    """Render actor profile database page."""
    st.set_page_config(page_title="D-OSINT | Threat Actor Profiles", layout="wide")
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)
    st.markdown("<h3 style='color:#00ff41'>[ THREAT ACTOR DATABASE ]</h3>", unsafe_allow_html=True)

    profiles = actor_demo_mode() if DEMO_MODE else load_all_profiles()
    summary = get_profile_summary(profiles)

    c = st.columns(4)
    c[0].metric("Total Actors", summary.get("total_actors", 0))
    c[1].metric("Critical Actors", summary.get("critical_actors", 0))
    c[2].metric("High Actors", summary.get("high_actors", 0))
    c[3].metric("Most Active", summary.get("most_active", ""))

    search = st.text_input("Search actor alias...").strip().lower()
    filtered = []
    for profile in profiles:
        aliases = [a.lower() for a in profile.get("aliases", [])]
        if not search or any(search in a for a in aliases):
            filtered.append(profile)

    for profile in filtered:
        alias = (profile.get("aliases") or ["UNKNOWN"])[0]
        header = f"[{profile.get('threat_level', 'LOW')}] {alias} | {profile.get('total_appearances',0)} appearances | last seen: {str(profile.get('last_seen',''))[:10]}"
        with st.expander(header):
            st.write("Aliases:", ", ".join(profile.get("aliases", [])))
            st.write("Associated URLs:", "\n".join(profile.get("associated_urls", [])[:5]))
            st.write("Top keywords:", ", ".join(profile.get("associated_keywords", [])[:10]))
            st.write("Recent activity:", profile.get("activity_log", [])[:3])
            st.write("Writing patterns:", profile.get("writing_patterns", {}))

    st.markdown("// ACTOR RELATIONSHIP NETWORK")
    graph_data = build_actor_url_graph(profiles, [])
    fig = render_plotly_graph(graph_data, title="Actor Network")
    if fig is not None:
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("MANUAL ACTOR NOTE")
    if profiles and not DEMO_MODE:
        alias_to_profile = {(p.get("aliases") or ["UNKNOWN"])[0]: p for p in profiles}
        selected = st.selectbox("Select actor", list(alias_to_profile.keys()))
        note = st.text_area("Add investigator note")
        if st.button("[SAVE NOTE]"):
            profile = alias_to_profile[selected]
            profile["notes"] = note
            save_profile(profile)
            st.success("Note saved")
            st.rerun()


render()
