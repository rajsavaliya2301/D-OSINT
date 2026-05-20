"""Main Streamlit application entrypoint for D-OSINT."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import streamlit as st

from config import DEMO_MODE
from llm import PRESET_PROMPTS, filter_results, generate_summary, refine_query
from llm_utils import get_model_choices
from modules.actor_profile import build_profiles_from_results
from modules.alerting import process_results_for_alerts
from modules.exporter import export_csv, export_pdf, get_download_link
from modules.graph_builder import build_keyword_cooccurrence_graph, render_plotly_graph
from modules.nlp_analysis import analyze_batch, get_nlp_summary
from modules.threat_scorer import get_severity_stats, score_results_batch
from modules.watchlist import get_watchlist_stats, load_watchlist, scan_results_against_watchlist
from scrape import scrape_multiple
from search import get_search_results

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
.block-container { max-width: 1200px; }
div[data-testid='stMetric'] { border: 1px solid #1f1f1f; background: #101010; border-radius: 0; }
</style>
"""


def save_investigation(
    query: str,
    refined_query: str,
    timestamp: str,
    model: str,
    preset: str,
    sources: list[dict],
    summary: str,
    threat_scores: dict,
    watchlist_stats: dict,
    nlp_summary: dict,
    actor_count: int,
) -> str:
    """Persist investigation payload to JSON storage and return path."""
    root = Path("data/investigations")
    root.mkdir(parents=True, exist_ok=True)
    filename = f"investigation_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
    out = root / filename
    payload = {
        "query": query,
        "refined_query": refined_query,
        "timestamp": timestamp,
        "model": model,
        "preset": preset,
        "sources": sources,
        "summary": summary,
        "threat_scores": threat_scores,
        "watchlist_stats": watchlist_stats,
        "nlp_summary": nlp_summary,
        "actor_count": actor_count,
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(out)


def _ensure_state() -> None:
    """Initialize required session-state keys for pipeline execution."""
    defaults = {
        "raw_results": [],
        "filtered": [],
        "scraped": {},
        "scored": [],
        "analyzed": [],
        "watchlist_results": [],
        "severity_stats": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "watchlist_stats": {"flagged_count": 0, "total_count": 0, "top_keywords": []},
        "nlp_summary": {"languages_detected": {}, "top_intents": [], "translated_count": 0, "hostile_content_count": 0},
        "actor_profiles": [],
        "new_alerts": [],
        "streamed_summary": "",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def main() -> None:
    """Render main application UI and execute the threat-intel pipeline."""
    st.set_page_config(page_title="D-OSINT | Dark Web Intelligence Platform", layout="wide")
    _ensure_state()
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)

    if DEMO_MODE:
        st.sidebar.markdown(
            '<div style="border:1px solid #ffd60a;padding:6px;margin:8px 0;font-family:monospace;font-size:10px;color:#ffd60a;letter-spacing:2px">'
            '[WARN] DEMO MODE ACTIVE<br>Live Tor queries disabled.<br>Sample data in use.'
            '</div>',
            unsafe_allow_html=True,
        )

    st.markdown("<h1 style='color:#00ff41;text-align:center'>[ D-OSINT ]</h1>", unsafe_allow_html=True)
    st.markdown("<p style='text-align:center;color:#999'>Dark Web Surveillance and Threat Intelligence Platform</p>", unsafe_allow_html=True)

    watchlist = load_watchlist()

    with st.form("search_form"):
        query = st.text_input("Enter investigation query")
        model = st.selectbox("Model", get_model_choices())
        selected_preset_label = st.selectbox("Preset", list(PRESET_PROMPTS.keys()))
        submitted = st.form_submit_button("[RUN INVESTIGATION]")

    status_slot = st.empty()

    if submitted and query.strip():
        refined = refine_query(query, model=model)

        with status_slot.container():
            with st.spinner("[SEARCH] Running onion search..."):
                if DEMO_MODE:
                    st.session_state.raw_results = [
                        {"title": "Demo source 1", "link": "http://demo1.onion", "snippet": "Ransomware topic"},
                        {"title": "Demo source 2", "link": "http://demo2.onion", "snippet": "Credential dump topic"},
                    ]
                else:
                    st.session_state.raw_results = get_search_results(refined, max_results=20)

        with status_slot.container():
            with st.spinner("[FILTER] Filtering results..."):
                st.session_state.filtered = filter_results(st.session_state.raw_results, model=model)

        with status_slot.container():
            with st.spinner("[SCRAPE] Scraping sources..."):
                urls = [item.get("link", "") for item in st.session_state.filtered if item.get("link")]
                if DEMO_MODE:
                    st.session_state.scraped = {u: f"Demo content for {u} with ransomware and leak mentions." for u in urls}
                else:
                    st.session_state.scraped = scrape_multiple(urls)

        # Stage 6a - Threat Scoring
        with status_slot.container():
            with st.spinner("[SCORE] Calculating threat scores..."):
                results_with_content = [
                    {
                        "title": item.get("title", ""),
                        "link": item.get("link", ""),
                        "content": st.session_state.scraped.get(item.get("link", ""), item.get("title", "")),
                    }
                    for item in st.session_state.filtered
                ]
                st.session_state.scored = score_results_batch(results_with_content, watchlist.get("keywords", []))
                st.session_state.severity_stats = get_severity_stats(st.session_state.scored)

        # Stage 6b - NLP Analysis
        with status_slot.container():
            with st.spinner("[NLP] Running language analysis..."):
                st.session_state.analyzed = analyze_batch(st.session_state.scored[:10])
                st.session_state.nlp_summary = get_nlp_summary(st.session_state.analyzed)

        # Stage 6c - Watchlist Scan
        with status_slot.container():
            with st.spinner("[WL] Scanning against watchlist..."):
                st.session_state.watchlist_results = scan_results_against_watchlist(st.session_state.analyzed, watchlist)
                st.session_state.watchlist_stats = get_watchlist_stats(st.session_state.watchlist_results)

        # Stage 6d - Actor Profiling
        with status_slot.container():
            with st.spinner("[ACT] Profiling threat actors..."):
                st.session_state.actor_profiles = build_profiles_from_results(st.session_state.analyzed)

        # Stage 6e - Alert Generation
        with status_slot.container():
            with st.spinner("[ALERT] Processing alerts..."):
                st.session_state.new_alerts = process_results_for_alerts(query, st.session_state.scored, min_severity="MEDIUM")

        with status_slot.container():
            with st.spinner("[LLM] Generating summary..."):
                st.session_state.streamed_summary = generate_summary(
                    query,
                    st.session_state.watchlist_results,
                    model=model,
                    preset=selected_preset_label,
                )

        save_investigation(
            query=query,
            refined_query=refined,
            timestamp=datetime.now().isoformat(),
            model=model,
            preset=selected_preset_label,
            sources=st.session_state.watchlist_results,
            summary=st.session_state.streamed_summary,
            threat_scores=st.session_state.severity_stats,
            watchlist_stats=st.session_state.watchlist_stats,
            nlp_summary=st.session_state.nlp_summary,
            actor_count=len(st.session_state.actor_profiles),
        )

    if st.session_state.streamed_summary:
        st.subheader("[FINDINGS]")
        st.markdown(st.session_state.streamed_summary)

        with st.expander("[SCORE] THREAT SCORE ANALYSIS", expanded=True):
            cols = st.columns(5)
            severity_colors = {
                "CRITICAL": "#ff003c",
                "HIGH": "#ff6b35",
                "MEDIUM": "#ffd60a",
                "LOW": "#00b4d8",
                "INFO": "#555555",
            }
            for idx, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]):
                count = st.session_state.severity_stats.get(sev, 0)
                cols[idx].markdown(
                    f'<div style="text-align:center;border:1px solid {severity_colors[sev]};padding:10px;font-family:monospace">'
                    f'<span style="color:{severity_colors[sev]};font-size:24px;font-weight:bold">{count}</span><br>'
                    f'<span style="color:#555;font-size:10px;letter-spacing:2px">{sev}</span></div>',
                    unsafe_allow_html=True,
                )

        with st.expander("[NLP] CONTENT ANALYSIS RESULTS", expanded=False):
            nlp = st.session_state.nlp_summary
            st.markdown(
                "**Languages Detected:** "
                + ", ".join(f"{k}({v})" for k, v in nlp.get("languages_detected", {}).items())
            )
            st.markdown(f"**Hostile Content:** {nlp.get('hostile_content_count', 0)} items")
            st.markdown(f"**Top Intents:** {', '.join(nlp.get('top_intents', []))}")
            if nlp.get("translated_count", 0) > 0:
                st.markdown(f"**Auto-translated:** {nlp['translated_count']} items")

        if st.session_state.new_alerts:
            critical_new = [a for a in st.session_state.new_alerts if a.get("severity") == "CRITICAL"]
            if critical_new:
                st.error(f"[CRITICAL ALERT] {len(critical_new)} CRITICAL threat(s) detected! Check Alert Center.")
            else:
                st.warning(f"[ALERT] {len(st.session_state.new_alerts)} new alert(s) generated. Check Alert Center.")

        st.markdown("---")
        st.markdown(
            '<p style="font-family:monospace;color:#555;font-size:11px;letter-spacing:2px">// EXPORT REPORT</p>',
            unsafe_allow_html=True,
        )
        exp_col1, exp_col2, exp_col3 = st.columns(3)

        if exp_col1.button("[PDF] EXPORT PDF REPORT"):
            with st.spinner("[GEN] Generating PDF..."):
                inv_for_export = {
                    "query": query if "query" in locals() else "",
                    "timestamp": datetime.now().isoformat(),
                    "model": model if "model" in locals() else "demo",
                    "preset": selected_preset_label if "selected_preset_label" in locals() else "Dark Web Threat Intel",
                    "summary": st.session_state.streamed_summary,
                    "sources": st.session_state.watchlist_results,
                    "threat_scores": st.session_state.severity_stats,
                    "nlp_summary": st.session_state.nlp_summary,
                    "actor_profiles": st.session_state.actor_profiles,
                    "watchlist_stats": st.session_state.watchlist_stats,
                }
                pdf_path = export_pdf(inv_for_export)
                st.markdown(get_download_link(pdf_path, "DOWNLOAD PDF", "application/pdf"), unsafe_allow_html=True)

        if exp_col2.button("[CSV] EXPORT SOURCES CSV"):
            csv_path = export_csv(st.session_state.scored)
            st.markdown(get_download_link(csv_path, "DOWNLOAD CSV", "text/csv"), unsafe_allow_html=True)

        if exp_col3.button("[NET] SHOW NETWORK GRAPH"):
            graph_data = build_keyword_cooccurrence_graph(st.session_state.scored)
            fig = render_plotly_graph(graph_data, "Keyword Network")
            if fig is not None:
                st.plotly_chart(fig, use_container_width=True)


if __name__ == "__main__":
    main()
