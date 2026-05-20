"""Deterministic threat scoring engine for dark web content."""

from __future__ import annotations

import logging
import re
from datetime import datetime

logger = logging.getLogger(__name__)


def score_content(text: str, title: str, url: str, watchlist_keywords: list[str]) -> dict:
    """Score content using deterministic keyword and pattern rules."""
    combined = f"{title} {text} {url}".lower()
    matched_keywords: list[str] = []
    matched_patterns: list[str] = []
    categories: list[str] = []

    critical_keywords = [
        "bomb", "explosives", "bioweapon", "murder for hire", "hitman",
        "human trafficking", "child", "csam", "terror", "attack plan",
        "government hack", "police database", "aadhaar leak",
    ]
    high_keywords = [
        "ransomware", "malware", "zero day", "exploit", "fullz", "stolen database",
        "credit card dump", "fake passport", "firearms", "weapons", "drug",
    ]
    medium_keywords = [
        "phishing", "scam", "fraud", "hacking service", "ddos", "botnet",
        "data breach", "leak", "hack", "credentials",
    ]
    low_keywords = ["darknet", "anonymous", "tor", "marketplace", "forum", "vpn", "proxy"]

    def _score_keywords(keywords: list[str], points: int, cap: int, category: str) -> int:
        subtotal = 0
        for kw in keywords:
            if kw in combined:
                subtotal += points
                matched_keywords.append(kw)
        if subtotal > 0:
            categories.append(category)
        return min(cap, subtotal)

    keyword_score = 0
    keyword_score += _score_keywords(critical_keywords, 35, 70, "CRITICAL_KEYWORD")
    keyword_score += _score_keywords(high_keywords, 20, 50, "HIGH_KEYWORD")
    keyword_score += _score_keywords(medium_keywords, 10, 30, "MEDIUM_KEYWORD")
    keyword_score += _score_keywords(low_keywords, 3, 15, "LOW_KEYWORD")

    pattern_score = 0
    patterns = [
        (r"\b\d{16}\b", 25, "CARD_16_DIGIT"),
        (r"\b\d{12}\b", 30, "AADHAAR_12_DIGIT"),
        (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", 30, "PAN_FORMAT"),
        (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 10, "EMAIL"),
        (r"[a-z2-7]{16,56}\.onion", 5, "ONION_URL"),
        (r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b|\b0x[a-fA-F0-9]{40}\b", 15, "CRYPTO_WALLET"),
        (r"(?:\+91[-\s]?)?[6-9]\d{9}\b", 20, "INDIAN_PHONE"),
    ]
    for pattern, points, tag in patterns:
        if re.search(pattern, text, flags=re.IGNORECASE):
            pattern_score += points
            matched_patterns.append(tag)

    watchlist_bonus = 0
    for keyword in watchlist_keywords:
        if keyword.lower() in combined:
            watchlist_bonus = 15
            categories.append("WATCHLIST_MATCH")
            break

    total_score = min(100, keyword_score + pattern_score + watchlist_bonus)

    if total_score >= 80:
        severity, color = "CRITICAL", "#ff003c"
    elif total_score >= 60:
        severity, color = "HIGH", "#ff6b35"
    elif total_score >= 40:
        severity, color = "MEDIUM", "#ffd60a"
    elif total_score >= 20:
        severity, color = "LOW", "#00b4d8"
    else:
        severity, color = "INFO", "#555555"

    explanation = (
        f"Scored at {total_score}/100 on {datetime.utcnow().isoformat()}Z using deterministic "
        f"rules (keyword={keyword_score}, pattern={pattern_score}, watchlist={watchlist_bonus})."
    )

    return {
        "score": int(total_score),
        "severity": severity,
        "severity_color": color,
        "matched_keywords": sorted(set(matched_keywords)),
        "matched_patterns": sorted(set(matched_patterns)),
        "categories": sorted(set(categories)),
        "explanation": explanation,
    }


def score_results_batch(results: list[dict], watchlist_keywords: list[str]) -> list[dict]:
    """Score a batch of result dictionaries and sort descending by score."""
    scored: list[dict] = []
    for result in results:
        title = result.get("title", "")
        link = result.get("link", "")
        content = result.get("content", "")
        threat_score = score_content(content, title, link, watchlist_keywords)
        item = dict(result)
        item["threat_score"] = threat_score
        scored.append(item)
    scored.sort(key=lambda x: x.get("threat_score", {}).get("score", 0), reverse=True)
    return scored


def get_severity_stats(scored_results: list[dict]) -> dict:
    """Return aggregated severity counts for scored results."""
    stats = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in scored_results:
        severity = item.get("threat_score", {}).get("severity", "INFO")
        if severity in stats:
            stats[severity] += 1
    return stats


def demo_mode() -> list[dict]:
    """Return hardcoded scored results for hackathon demonstrations."""
    return [
        {
            "title": "Gov Database Attack Plan",
            "link": "http://alpha-threat.onion/post/1",
            "content": "attack plan and police database breach with aadhaar leak",
            "threat_score": {
                "score": 95,
                "severity": "CRITICAL",
                "severity_color": "#ff003c",
                "matched_keywords": ["attack plan", "police database", "aadhaar leak"],
                "matched_patterns": [],
                "categories": ["CRITICAL_KEYWORD"],
                "explanation": "Critical multi-keyword match.",
            },
        },
        {
            "title": "Ransomware Affiliate Recruitment",
            "link": "http://beta-threat.onion/post/22",
            "content": "ransomware exploit zero day fullz package",
            "threat_score": {
                "score": 72,
                "severity": "HIGH",
                "severity_color": "#ff6b35",
                "matched_keywords": ["ransomware", "zero day", "exploit", "fullz"],
                "matched_patterns": [],
                "categories": ["HIGH_KEYWORD"],
                "explanation": "High-risk malware trade.",
            },
        },
        {
            "title": "Firearms and Drug Listing",
            "link": "http://gamma-threat.onion/post/8",
            "content": "weapons firearms and drug shipment",
            "threat_score": {
                "score": 68,
                "severity": "HIGH",
                "severity_color": "#ff6b35",
                "matched_keywords": ["weapons", "firearms", "drug"],
                "matched_patterns": [],
                "categories": ["HIGH_KEYWORD"],
                "explanation": "High-risk illicit trade indicators.",
            },
        },
        {
            "title": "Credential Dump Offer",
            "link": "http://delta-threat.onion/post/90",
            "content": "credentials leak dump with phishing kit",
            "threat_score": {
                "score": 48,
                "severity": "MEDIUM",
                "severity_color": "#ffd60a",
                "matched_keywords": ["credentials", "leak", "phishing"],
                "matched_patterns": [],
                "categories": ["MEDIUM_KEYWORD"],
                "explanation": "Credential compromise activity.",
            },
        },
        {
            "title": "Darknet Forum Chatter",
            "link": "http://epsilon-threat.onion/post/101",
            "content": "darknet forum anonymous proxy vpn",
            "threat_score": {
                "score": 25,
                "severity": "LOW",
                "severity_color": "#00b4d8",
                "matched_keywords": ["darknet", "forum", "anonymous", "proxy", "vpn"],
                "matched_patterns": [],
                "categories": ["LOW_KEYWORD"],
                "explanation": "Low-risk contextual mentions.",
            },
        },
    ]
