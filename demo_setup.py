"""Populate demo artifacts for offline hackathon presentation."""

from __future__ import annotations

import datetime
import json
import pathlib

from modules.actor_profile import demo_mode as actor_demo
from modules.actor_profile import save_profile
from modules.alerting import demo_mode as alert_demo
from modules.alerting import save_alerts
from modules.watchlist import demo_mode as wl_demo
from modules.watchlist import save_watchlist


def setup_demo_data() -> None:
    """Create deterministic demo data across alerts, actors, watchlist, and investigations."""
    print("[DEMO SETUP] Creating sample alerts...")
    save_alerts(alert_demo())

    print("[DEMO SETUP] Creating sample actor profiles...")
    for profile in actor_demo():
        save_profile(profile)

    print("[DEMO SETUP] Setting up watchlist...")
    save_watchlist(wl_demo())

    print("[DEMO SETUP] Creating sample investigation...")
    pathlib.Path("data/investigations").mkdir(parents=True, exist_ok=True)
    sample_inv = {
        "timestamp": datetime.datetime.now().isoformat(),
        "query": "india bank credentials dark web",
        "refined_query": "india bank credentials leak",
        "model": "demo",
        "preset": "Dark Web Threat Intel",
        "sources": [
            {"title": "India Banking Credentials Database 2024", "link": "http://example.onion/dump"},
            {"title": "SBI HDFC ICICI Login Dump Fresh", "link": "http://example2.onion/india"},
        ],
        "summary": "## INTELLIGENCE FINDINGS\n\nA significant data exposure involving Indian banking credentials was identified across multiple dark web marketplaces...",
        "threat_scores": {"CRITICAL": 2, "HIGH": 5, "MEDIUM": 8, "LOW": 3, "INFO": 1},
        "watchlist_stats": {"flagged_count": 7, "total_count": 19, "top_keywords": ["credentials", "india", "bank", "dump", "fresh"]},
        "nlp_summary": {"languages_detected": {"English": 12, "Russian": 3, "Hindi": 2}, "hostile_content_count": 7, "top_intents": ["DATA_SALE", "CREDENTIAL_LEAK"], "translated_count": 5},
        "actor_count": 3,
    }
    with open("data/investigations/investigation_demo.json", "w", encoding="utf-8") as file_obj:
        json.dump(sample_inv, file_obj, indent=2)

    print("[DEMO SETUP] Complete. Run: streamlit run ui.py")


if __name__ == "__main__":
    setup_demo_data()
