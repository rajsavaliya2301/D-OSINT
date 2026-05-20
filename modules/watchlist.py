"""Watchlist management utilities for keyword and pattern monitoring."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


def load_watchlist(path: str = "data/watchlists/default_watchlist.json") -> dict:
    """Load watchlist JSON from disk with safe fallback on errors."""
    try:
        watchlist_path = Path(path)
        if not watchlist_path.exists():
            return {"name": "", "created": "", "keywords": [], "patterns": []}
        with watchlist_path.open("r", encoding="utf-8") as file_obj:
            data = json.load(file_obj)
        data.setdefault("keywords", [])
        data.setdefault("patterns", [])
        return data
    except Exception as exc:
        logger.exception("Failed to load watchlist: %s", exc)
        return {"name": "", "created": "", "keywords": [], "patterns": []}


def save_watchlist(watchlist: dict, path: str = "data/watchlists/default_watchlist.json") -> bool:
    """Persist watchlist JSON to disk."""
    try:
        watchlist_path = Path(path)
        watchlist_path.parent.mkdir(parents=True, exist_ok=True)
        watchlist.setdefault("created", datetime.utcnow().strftime("%Y-%m-%d"))
        watchlist.setdefault("keywords", [])
        watchlist.setdefault("patterns", [])
        with watchlist_path.open("w", encoding="utf-8") as file_obj:
            json.dump(watchlist, file_obj, indent=2)
        return True
    except Exception as exc:
        logger.exception("Failed to save watchlist: %s", exc)
        return False


def add_keyword(watchlist: dict, keyword: str) -> dict:
    """Add a keyword if missing and return updated watchlist."""
    watchlist.setdefault("keywords", [])
    normalized = keyword.strip()
    if normalized and normalized not in watchlist["keywords"]:
        watchlist["keywords"].append(normalized)
    return watchlist


def remove_keyword(watchlist: dict, keyword: str) -> dict:
    """Remove a keyword if present and return updated watchlist."""
    watchlist.setdefault("keywords", [])
    watchlist["keywords"] = [kw for kw in watchlist["keywords"] if kw != keyword]
    return watchlist


def match_content(text: str, watchlist: dict) -> dict:
    """Scan content against watchlist keywords and regex patterns."""
    content = (text or "").lower()
    matched_keywords: list[str] = []
    matched_patterns: list[tuple] = []

    for keyword in watchlist.get("keywords", []):
        if keyword.lower() in content:
            matched_keywords.append(keyword)

    for pattern in watchlist.get("patterns", []):
        try:
            matches = re.findall(pattern, text or "", flags=re.IGNORECASE)
            for match in matches:
                matched_value = match if isinstance(match, str) else " ".join(match)
                matched_patterns.append((pattern, matched_value))
        except re.error:
            logger.warning("Invalid watchlist regex pattern ignored: %s", pattern)

    total_matches = len(matched_keywords) + len(matched_patterns)
    return {
        "matched_keywords": sorted(set(matched_keywords)),
        "matched_patterns": matched_patterns,
        "total_matches": total_matches,
        "is_flagged": total_matches > 0,
    }


def scan_results_against_watchlist(results: list[dict], watchlist: dict) -> list[dict]:
    """Attach watchlist match data to each result and sort by relevance."""
    scanned: list[dict] = []
    for result in results:
        text = f"{result.get('title', '')} {result.get('content', '')}".strip()
        match = match_content(text, watchlist)
        item = dict(result)
        item["watchlist_match"] = match
        scanned.append(item)

    scanned.sort(
        key=lambda x: (
            not x.get("watchlist_match", {}).get("is_flagged", False),
            -x.get("watchlist_match", {}).get("total_matches", 0),
        )
    )
    return scanned


def get_watchlist_stats(results: list[dict]) -> dict:
    """Compute aggregated watchlist statistics from scanned results."""
    keyword_freq: dict[str, int] = {}
    flagged_count = 0
    for result in results:
        match = result.get("watchlist_match", {})
        if match.get("is_flagged"):
            flagged_count += 1
        for kw in match.get("matched_keywords", []):
            keyword_freq[kw] = keyword_freq.get(kw, 0) + 1

    top_keywords = [kw for kw, _ in sorted(keyword_freq.items(), key=lambda x: x[1], reverse=True)[:5]]
    return {
        "flagged_count": flagged_count,
        "total_count": len(results),
        "top_keywords": top_keywords,
    }


def demo_mode() -> dict:
    """Return a sample watchlist tuned for Indian cybercrime cases."""
    return {
        "name": "Demo LEA Watchlist",
        "created": "2026-05-28",
        "keywords": [
            "credit card dump", "aadhaar", "pan card", "drug marketplace", "ransomware",
            "upi fraud", "police database", "government hack", "fake passport", "fullz",
        ],
        "patterns": [
            r"\b\d{12}\b",
            r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        ],
    }
