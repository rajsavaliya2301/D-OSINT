"""Threat actor profiling module for persistent intelligence tracking."""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

PROFILE_DIR = Path("data/actor_profiles")


def load_all_profiles() -> list[dict]:
    """Load all actor profiles from the profile directory."""
    profiles: list[dict] = []
    try:
        PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        for path in PROFILE_DIR.glob("*.json"):
            with path.open("r", encoding="utf-8") as file_obj:
                profiles.append(json.load(file_obj))
    except Exception as exc:
        logger.exception("Failed loading profiles: %s", exc)
    return profiles


def save_profile(profile: dict) -> bool:
    """Save a single actor profile JSON to disk."""
    try:
        PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        actor_id = profile.get("actor_id", uuid.uuid4().hex[:8])
        profile["actor_id"] = actor_id
        with (PROFILE_DIR / f"{actor_id}.json").open("w", encoding="utf-8") as file_obj:
            json.dump(profile, file_obj, indent=2)
        return True
    except Exception as exc:
        logger.exception("Failed saving profile: %s", exc)
        return False


def extract_aliases_from_text(text: str, url: str) -> list[str]:
    """Extract potential actor aliases from source text."""
    _ = url
    content = text or ""
    patterns = [
        r"@([a-zA-Z0-9_]{3,20})",
        r"(?:user|by|author|posted by|seller)[:\s]+([a-zA-Z0-9_\-]{3,20})",
        r"(?:pgp|key)[:\s]+([A-F0-9]{8,16})",
        r"\[([a-zA-Z0-9_\-]{3,15})\]",
    ]
    stop = {"http", "www", "onion", "html", "php", "net", "org"}
    aliases: set[str] = set()
    for pattern in patterns:
        for match in re.findall(pattern, content, flags=re.IGNORECASE):
            candidate = str(match).strip()
            if candidate and candidate.lower() not in stop:
                aliases.add(candidate)
    return sorted(aliases)


def analyze_writing_style(text: str) -> dict:
    """Generate writing pattern features for behavioral fingerprinting."""
    content = (text or "").strip()
    words = [w.lower() for w in re.findall(r"[a-zA-Z0-9_']+", content)]
    stopwords = {"the", "a", "an", "is", "in", "of", "and", "to", "for", "on"}
    filtered = [w for w in words if w not in stopwords]

    common_words = [word for word, _ in Counter(filtered).most_common(10)]
    sentences = [s for s in re.split(r"[.!?]+", content) if s.strip()]
    avg_sentence_len = (sum(len(s.split()) for s in sentences) / max(1, len(sentences)))

    if avg_sentence_len < 10:
        complexity = "SIMPLE"
    elif avg_sentence_len < 20:
        complexity = "MODERATE"
    else:
        complexity = "COMPLEX"

    lower = content.lower()
    return {
        "avg_message_length": float(len(content.split())),
        "common_words": common_words,
        "uses_pgp": ("pgp" in lower) or ("-----begin" in lower) or ("fingerprint" in lower),
        "languages": [],
        "sentence_complexity": complexity,
    }


def find_or_create_profile(alias: str, url: str, content: str, threat_score: int, intent: str) -> dict:
    """Find existing alias profile or create a new one, then update activity details."""
    profiles = load_all_profiles()
    target: dict | None = None
    for profile in profiles:
        aliases = [a.lower() for a in profile.get("aliases", [])]
        if alias.lower() in aliases:
            target = profile
            break

    now = datetime.utcnow().isoformat()
    snippet = (content or "")[:200]

    if target is None:
        target = {
            "actor_id": uuid.uuid4().hex[:8],
            "aliases": [alias],
            "first_seen": now,
            "last_seen": now,
            "associated_urls": [url] if url else [],
            "associated_keywords": [],
            "activity_log": [],
            "writing_patterns": {
                "avg_message_length": 0.0,
                "common_words": [],
                "uses_pgp": False,
                "languages": [],
            },
            "threat_level": "LOW",
            "total_appearances": 0,
            "notes": "",
        }

    target.setdefault("aliases", [])
    if alias not in target["aliases"]:
        target["aliases"].append(alias)

    target["last_seen"] = now
    target["total_appearances"] = int(target.get("total_appearances", 0)) + 1

    urls = set(target.get("associated_urls", []))
    if url:
        urls.add(url)
    target["associated_urls"] = sorted(urls)

    target.setdefault("activity_log", []).append(
        {
            "timestamp": now,
            "source_url": url,
            "content_snippet": snippet,
            "threat_score": int(threat_score),
            "intent": intent,
        }
    )

    level = "LOW"
    if threat_score >= 80:
        level = "CRITICAL"
    elif threat_score >= 60:
        level = "HIGH"
    elif threat_score >= 40:
        level = "MEDIUM"
    target["threat_level"] = level

    patterns = analyze_writing_style(content)
    existing_languages = set(target.get("writing_patterns", {}).get("languages", []))
    existing_languages.update(patterns.get("languages", []))
    patterns["languages"] = sorted(existing_languages)
    target["writing_patterns"] = patterns

    save_profile(target)
    return target


def build_profiles_from_results(scored_results: list[dict]) -> list[dict]:
    """Create or update actor profiles by extracting aliases from scored results."""
    updated_profiles: dict[str, dict] = {}
    for result in scored_results:
        url = result.get("link", "")
        title = result.get("title", "")
        content = result.get("content", "")
        text = f"{title}\n{content}".strip()
        aliases = extract_aliases_from_text(text, url)
        if not aliases:
            continue

        score_obj = result.get("threat_score", {})
        score_value = score_obj.get("score", result.get("score", 0))
        intent = result.get("nlp", {}).get("intent", {}).get("primary_intent", "UNKNOWN")

        for alias in aliases:
            profile = find_or_create_profile(alias, url, content, int(score_value), intent)
            updated_profiles[profile["actor_id"]] = profile
    return list(updated_profiles.values())


def get_profile_summary(profiles: list[dict]) -> dict:
    """Return high-level summary statistics for actor profiles."""
    total = len(profiles)
    critical = sum(1 for p in profiles if p.get("threat_level") == "CRITICAL")
    high = sum(1 for p in profiles if p.get("threat_level") == "HIGH")

    most_active_alias = ""
    newest_alias = ""
    if profiles:
        most_active = max(profiles, key=lambda p: p.get("total_appearances", 0))
        most_active_alias = (most_active.get("aliases") or [""])[0]
        newest = max(profiles, key=lambda p: p.get("last_seen", ""))
        newest_alias = (newest.get("aliases") or [""])[0]

    return {
        "total_actors": total,
        "critical_actors": critical,
        "high_actors": high,
        "most_active": most_active_alias,
        "newest": newest_alias,
    }


def demo_mode() -> list[dict]:
    """Return realistic actor profile demo dataset for presentations."""
    return [
        {
            "actor_id": "a1b2c3d4",
            "aliases": ["DarkPrince_99"],
            "first_seen": "2026-02-11T10:00:00",
            "last_seen": "2026-05-19T19:40:00",
            "associated_urls": ["http://dp99hub.onion", "http://dp99leak.onion"],
            "associated_keywords": ["ransomware", "exploit", "leak"],
            "activity_log": [
                {
                    "timestamp": "2026-05-19T19:40:00",
                    "source_url": "http://dp99hub.onion",
                    "content_snippet": "Ransom operation targeting finance infra...",
                    "threat_score": 92,
                    "intent": "EXTORTION",
                }
            ],
            "writing_patterns": {
                "avg_message_length": 84.3,
                "common_words": ["target", "payload", "decryptor", "deadline"],
                "uses_pgp": True,
                "languages": ["Russian"],
            },
            "threat_level": "CRITICAL",
            "total_appearances": 47,
            "notes": "Core ransomware affiliate with India-relevant references.",
        },
        {
            "actor_id": "e5f6g7h8",
            "aliases": ["sh4dow_sell3r"],
            "first_seen": "2026-03-01T08:30:00",
            "last_seen": "2026-05-18T16:20:00",
            "associated_urls": ["http://cardshadow.onion"],
            "associated_keywords": ["credit card dump", "fullz", "cvv"],
            "activity_log": [],
            "writing_patterns": {
                "avg_message_length": 46.0,
                "common_words": ["fresh", "records", "price", "bulk"],
                "uses_pgp": False,
                "languages": ["English"],
            },
            "threat_level": "HIGH",
            "total_appearances": 23,
            "notes": "Carding broker with frequent data sale listings.",
        },
        {
            "actor_id": "i9j0k1l2",
            "aliases": ["Anonymous_IND"],
            "first_seen": "2026-04-20T14:00:00",
            "last_seen": "2026-05-17T12:12:00",
            "associated_urls": ["http://indbroker.onion"],
            "associated_keywords": ["aadhaar", "pan card", "database"],
            "activity_log": [],
            "writing_patterns": {
                "avg_message_length": 32.1,
                "common_words": ["records", "india", "auth", "dump"],
                "uses_pgp": False,
                "languages": ["Hindi", "English"],
            },
            "threat_level": "MEDIUM",
            "total_appearances": 8,
            "notes": "Regional data broker with mixed-language posts.",
        },
    ]
