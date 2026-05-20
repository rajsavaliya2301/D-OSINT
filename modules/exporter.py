"""Export investigation reports in JSON, CSV, and PDF formats."""

from __future__ import annotations

import base64
import json
from datetime import datetime
from pathlib import Path
from typing import Any

REPORT_DIR = Path("data/reports")


def _timestamped_filename(prefix: str, extension: str, filename: str | None = None) -> str:
    """Build a deterministic timestamped output filename."""
    if filename:
        return filename
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{ts}.{extension}"


def export_json(investigation: dict, filename: str = None) -> str:
    """Export investigation payload to JSON and return output path."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = REPORT_DIR / _timestamped_filename("investigation", "json", filename)
    with out_path.open("w", encoding="utf-8") as file_obj:
        json.dump(investigation, file_obj, indent=2, ensure_ascii=False)
    return str(out_path)


def export_csv(scored_results: list[dict], filename: str = None) -> str:
    """Export scored result list to CSV and return output path."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = REPORT_DIR / _timestamped_filename("sources", "csv", filename)
    try:
        import pandas as pd

        rows: list[dict[str, Any]] = []
        for idx, item in enumerate(scored_results, start=1):
            ts = item.get("threat_score", {})
            nlp = item.get("nlp", {})
            rows.append(
                {
                    "rank": idx,
                    "title": item.get("title", ""),
                    "url": item.get("link", ""),
                    "threat_score": ts.get("score", item.get("score", 0)),
                    "severity": ts.get("severity", item.get("severity", "INFO")),
                    "matched_keywords": ", ".join(ts.get("matched_keywords", [])),
                    "language": nlp.get("language", {}).get("language_name", "Unknown"),
                    "sentiment": nlp.get("sentiment", {}).get("sentiment", "NEUTRAL"),
                    "intent": nlp.get("intent", {}).get("primary_intent", "UNKNOWN"),
                    "watchlist_flagged": item.get("watchlist_match", {}).get("is_flagged", False),
                }
            )
        frame = pd.DataFrame(rows)
        frame.to_csv(out_path, index=False)
    except Exception:
        # Safe fallback writer when pandas is unavailable.
        headers = ["rank", "title", "url", "threat_score", "severity", "matched_keywords", "language", "sentiment", "intent", "watchlist_flagged"]
        lines = [",".join(headers)]
        for idx, item in enumerate(scored_results, start=1):
            ts = item.get("threat_score", {})
            line = [
                str(idx),
                str(item.get("title", "")).replace(",", " "),
                str(item.get("link", "")).replace(",", " "),
                str(ts.get("score", item.get("score", 0))),
                str(ts.get("severity", item.get("severity", "INFO"))),
                " ".join(ts.get("matched_keywords", [])),
                str(item.get("nlp", {}).get("language", {}).get("language_name", "Unknown")),
                str(item.get("nlp", {}).get("sentiment", {}).get("sentiment", "NEUTRAL")),
                str(item.get("nlp", {}).get("intent", {}).get("primary_intent", "UNKNOWN")),
                str(item.get("watchlist_match", {}).get("is_flagged", False)),
            ]
            lines.append(",".join(line))
        out_path.write_text("\n".join(lines), encoding="utf-8")
    return str(out_path)


def _pdf_severity_color(pdf: Any, severity: str) -> None:
    """Set PDF text color for severity values."""
    color_map = {
        "CRITICAL": (255, 0, 60),
        "HIGH": (255, 107, 53),
        "MEDIUM": (255, 214, 10),
        "LOW": (0, 180, 216),
        "INFO": (85, 85, 85),
    }
    r, g, b = color_map.get(severity, (255, 255, 255))
    pdf.set_text_color(r, g, b)


def export_pdf(investigation: dict, filename: str = None) -> str:
    """Generate a LEA-ready PDF report and return output path."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = REPORT_DIR / _timestamped_filename("report", "pdf", filename)

    try:
        from fpdf import FPDF
    except Exception:
        fallback = {
            "error": "fpdf2 unavailable",
            "investigation": investigation,
        }
        return export_json(fallback, filename=out_path.with_suffix(".json").name)

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=12)

    # PAGE 1 - COVER PAGE
    pdf.add_page()
    pdf.set_fill_color(0, 0, 0)
    pdf.rect(0, 0, 210, 297, style="F")
    pdf.set_text_color(0, 255, 65)
    pdf.set_font("Courier", "B", 30)
    pdf.ln(20)
    pdf.cell(0, 16, "D-OSINT", ln=True, align="C")

    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Courier", "B", 13)
    pdf.cell(0, 10, "DARK WEB THREAT INTELLIGENCE REPORT", ln=True, align="C")

    pdf.set_draw_color(0, 255, 65)
    pdf.line(20, pdf.get_y() + 2, 190, pdf.get_y() + 2)
    pdf.ln(10)

    ts = investigation.get("timestamp", datetime.utcnow().isoformat())
    inv_id = datetime.utcnow().strftime("INV-%Y%m%d-%H%M%S")
    rows = [
        ("INVESTIGATION ID", inv_id),
        ("QUERY", str(investigation.get("query", ""))[:90]),
        ("DATE", ts),
        ("MODEL", str(investigation.get("model", ""))),
        ("CLASSIFICATION", "LAW ENFORCEMENT SENSITIVE"),
    ]
    pdf.set_font("Courier", "", 11)
    for key, value in rows:
        pdf.set_text_color(0, 255, 65)
        pdf.cell(56, 8, key)
        pdf.set_text_color(255, 255, 255)
        pdf.multi_cell(130, 8, f": {value}")

    pdf.set_y(280)
    pdf.set_text_color(140, 140, 140)
    pdf.set_font("Courier", "", 10)
    pdf.cell(0, 8, "Generated by D-OSINT | Cybercrime Intelligence Platform", align="C")

    # PAGE 2 - EXECUTIVE SUMMARY
    pdf.add_page()
    pdf.set_fill_color(10, 10, 10)
    pdf.rect(0, 0, 210, 297, style="F")
    pdf.set_font("Courier", "B", 16)
    pdf.set_text_color(0, 255, 65)
    pdf.cell(0, 12, "EXECUTIVE SUMMARY", ln=True)

    threat_scores = investigation.get("threat_scores", {})
    nlp_summary = investigation.get("nlp_summary", {})
    actor_profiles = investigation.get("actor_profiles", [])
    watchlist_stats = investigation.get("watchlist_stats", {})

    pdf.set_font("Courier", "", 11)
    pdf.set_text_color(255, 255, 255)
    pdf.multi_cell(
        0,
        8,
        "Threat Statistics: "
        f"CRITICAL={threat_scores.get('CRITICAL', 0)} | "
        f"HIGH={threat_scores.get('HIGH', 0)} | "
        f"MEDIUM={threat_scores.get('MEDIUM', 0)} | "
        f"LOW={threat_scores.get('LOW', 0)}",
    )
    pdf.multi_cell(
        0,
        8,
        "NLP Summary: "
        f"languages={nlp_summary.get('languages_detected', {})} | "
        f"hostile_content={nlp_summary.get('hostile_content_count', 0)}",
    )
    pdf.multi_cell(0, 8, f"Actor Count: {len(actor_profiles)}")
    pdf.multi_cell(0, 8, f"Top Watchlist Keywords: {', '.join(watchlist_stats.get('top_keywords', [])[:5])}")

    # PAGE 3/4 - INTELLIGENCE FINDINGS (max 2 pages)
    summary = str(investigation.get("summary", "No summary available."))
    for idx in range(2):
        chunk = summary[idx * 3500:(idx + 1) * 3500]
        if not chunk:
            break
        pdf.add_page()
        pdf.set_fill_color(10, 10, 10)
        pdf.rect(0, 0, 210, 297, style="F")
        pdf.set_font("Courier", "B", 16)
        pdf.set_text_color(0, 255, 65)
        pdf.cell(0, 12, "INTELLIGENCE FINDINGS", ln=True)
        pdf.set_font("Courier", "", 10)
        pdf.set_text_color(255, 255, 255)
        lines = [chunk[i:i + 180] for i in range(0, len(chunk), 180)]
        pdf.multi_cell(0, 6, "\n".join(lines))

    # PAGE 4/5 - SOURCE ANALYSIS TABLE
    pdf.add_page()
    pdf.set_fill_color(10, 10, 10)
    pdf.rect(0, 0, 210, 297, style="F")
    pdf.set_font("Courier", "B", 16)
    pdf.set_text_color(0, 255, 65)
    pdf.cell(0, 12, "SOURCE ANALYSIS TABLE", ln=True)

    pdf.set_font("Courier", "B", 9)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(8, 8, "#", border=1)
    pdf.cell(80, 8, "Source URL", border=1)
    pdf.cell(22, 8, "Severity", border=1)
    pdf.cell(15, 8, "Score", border=1)
    pdf.cell(65, 8, "Keywords", border=1, ln=True)

    for idx, src in enumerate(investigation.get("sources", [])[:20], start=1):
        ts_data = src.get("threat_score", src.get("threat", {}))
        severity = ts_data.get("severity", "INFO")
        score = ts_data.get("score", src.get("score", 0))
        keywords = ", ".join(ts_data.get("matched_keywords", [])[:3])
        url = str(src.get("link", src.get("url", "")))[:50]

        pdf.set_text_color(255, 255, 255)
        pdf.cell(8, 8, str(idx), border=1)
        pdf.cell(80, 8, url, border=1)
        _pdf_severity_color(pdf, severity)
        pdf.cell(22, 8, severity, border=1)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(15, 8, str(score), border=1)
        pdf.cell(65, 8, keywords[:40], border=1, ln=True)

    # PAGE 5 - THREAT ACTOR PROFILES (if any)
    if actor_profiles:
        pdf.add_page()
        pdf.set_fill_color(10, 10, 10)
        pdf.rect(0, 0, 210, 297, style="F")
        pdf.set_font("Courier", "B", 16)
        pdf.set_text_color(0, 255, 65)
        pdf.cell(0, 12, "THREAT ACTOR PROFILES", ln=True)

        for profile in actor_profiles[:10]:
            alias = (profile.get("aliases") or ["UNKNOWN"])[0]
            pdf.set_text_color(255, 255, 255)
            pdf.set_font("Courier", "B", 11)
            pdf.multi_cell(
                0,
                7,
                f"Alias: {alias} | Threat: {profile.get('threat_level', 'LOW')} | "
                f"Appearances: {profile.get('total_appearances', 0)}",
            )
            pdf.set_font("Courier", "", 10)
            pdf.multi_cell(
                0,
                6,
                f"First Seen: {profile.get('first_seen', '')} | Last Seen: {profile.get('last_seen', '')}",
            )
            pdf.multi_cell(0, 6, f"URLs: {', '.join(profile.get('associated_urls', [])[:5])}")
            pdf.ln(2)

    # LAST PAGE - DISCLAIMER
    pdf.add_page()
    pdf.set_fill_color(0, 0, 0)
    pdf.rect(0, 0, 210, 297, style="F")
    pdf.set_font("Courier", "B", 13)
    pdf.set_text_color(255, 255, 255)
    pdf.multi_cell(0, 10, "This report is generated for law enforcement use only.\nUnauthorized distribution is prohibited.")
    pdf.ln(4)
    pdf.set_font("Courier", "", 11)
    pdf.multi_cell(0, 8, f"D-OSINT version: 1.0\nGenerated: {datetime.utcnow().isoformat()}Z")

    pdf.output(str(out_path))
    return str(out_path)


def get_download_link(filepath: str, label: str, mime: str) -> str:
    """Return base64 HTML anchor tag suitable for Streamlit download links."""
    path = Path(filepath)
    data = path.read_bytes()
    b64 = base64.b64encode(data).decode("utf-8")
    return f'<a href="data:{mime};base64,{b64}" download="{path.name}" style="color:#00ff41;text-decoration:none;">[DL] {label}</a>'
