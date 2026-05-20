"""Report generation and export management page."""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from modules.exporter import export_csv, export_json, export_pdf, get_download_link
from modules.graph_builder import build_keyword_cooccurrence_graph, render_plotly_graph

TERMINAL_CSS = """
<style>
html, body, .stApp { background: #0a0a0a; color: #cfcfcf; font-family: 'Courier New', monospace; }
</style>
"""


def _load_investigations() -> list[tuple[str, dict]]:
    """Load investigation files and parsed JSON payloads."""
    root = Path("data/investigations")
    root.mkdir(parents=True, exist_ok=True)
    out: list[tuple[str, dict]] = []
    for path in sorted(root.glob("*.json")):
        try:
            out.append((path.name, json.loads(path.read_text(encoding="utf-8"))))
        except Exception:
            continue
    return out


def render() -> None:
    """Render reports page for export and graph operations."""
    st.set_page_config(page_title="D-OSINT | Export & Reports", layout="wide")
    st.markdown(TERMINAL_CSS, unsafe_allow_html=True)
    st.markdown("<h3 style='color:#00ff41'>[ INTELLIGENCE REPORT GENERATOR ]</h3>", unsafe_allow_html=True)

    investigations = _load_investigations()
    if not investigations:
        st.info("No investigations found in data/investigations/.")
        return

    names = [name for name, _ in investigations]
    selected = st.selectbox("Select investigation", names)
    investigation = dict(investigations[names.index(selected)][1])

    st.write("Query:", investigation.get("query", ""))
    st.write("Timestamp:", investigation.get("timestamp", ""))
    st.write("Sources:", len(investigation.get("sources", [])))

    c1, c2, c3 = st.columns(3)
    if c1.button("[GENERATE PDF REPORT]"):
        path = export_pdf(investigation)
        st.success("PDF generated")
        st.markdown(get_download_link(path, "DOWNLOAD PDF", "application/pdf"), unsafe_allow_html=True)
        st.caption("LEA-ready format. Suitable for court submission.")

    if c2.button("[EXPORT SOURCES CSV]"):
        path = export_csv(investigation.get("sources", []))
        st.markdown(get_download_link(path, "DOWNLOAD CSV", "text/csv"), unsafe_allow_html=True)

    if c3.button("[EXPORT RAW JSON]"):
        path = export_json(investigation)
        st.markdown(get_download_link(path, "DOWNLOAD JSON", "application/json"), unsafe_allow_html=True)

    if st.button("[GENERATE THREAT NETWORK GRAPH]"):
        graph_data = build_keyword_cooccurrence_graph(investigation.get("sources", []))
        fig = render_plotly_graph(graph_data, title="Investigation Keyword Network")
        if fig is not None:
            st.plotly_chart(fig, use_container_width=True)
            html_out = Path("data/reports/graph_network.html")
            fig.write_html(str(html_out))
            st.markdown(get_download_link(str(html_out), "DOWNLOAD GRAPH HTML", "text/html"), unsafe_allow_html=True)

    if st.button("[GENERATE REPORT FOR ALL INVESTIGATIONS]"):
        bar = st.progress(0)
        total = len(investigations)
        for idx, (_, inv) in enumerate(investigations, start=1):
            export_pdf(inv)
            bar.progress(idx / total)
        st.success("Bulk PDF generation complete.")

    with st.expander("[API] SIEM INTEGRATION"):
        schema = {
            "timestamp": "ISO-8601",
            "query": "string",
            "threat_scores": {"CRITICAL": "int", "HIGH": "int", "MEDIUM": "int", "LOW": "int", "INFO": "int"},
            "alerts": [{"severity": "string", "source_url": "string", "intent": "string"}],
            "actors": [{"alias": "string", "threat_level": "string", "last_seen": "ISO-8601"}],
        }
        if st.button("[COPY JSON SCHEMA]"):
            st.code(json.dumps(schema, indent=2), language="json")
        st.write("This data format is compatible with Splunk, IBM QRadar, and Microsoft Sentinel SIEM platforms.")


render()
