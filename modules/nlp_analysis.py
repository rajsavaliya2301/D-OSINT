"""NLP analysis helpers for language, translation, sentiment, and intent."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

try:
    from langdetect import detect
except Exception:
    detect = None

try:
    from deep_translator import GoogleTranslator
except Exception:
    GoogleTranslator = None


def detect_language(text: str) -> dict:
    """Detect language code and map to friendly name."""
    lang_map = {
        "en": "English",
        "hi": "Hindi",
        "ru": "Russian",
        "ar": "Arabic",
        "zh-cn": "Chinese",
        "fr": "French",
        "de": "German",
        "es": "Spanish",
        "unknown": "Unknown",
    }
    try:
        if not text or detect is None:
            raise ValueError("Language detection unavailable")
        code = detect(text)
        return {
            "language_code": code,
            "language_name": lang_map.get(code, code.upper()),
            "confidence": "medium",
        }
    except Exception as exc:
        logger.debug("Language detect fallback: %s", exc)
        return {"language_code": "unknown", "language_name": "Unknown", "confidence": "low"}


def translate_to_english(text: str, source_lang: str = "auto") -> dict:
    """Translate text to English with safe fallback on provider errors."""
    payload = (text or "")[:4000]
    try:
        if GoogleTranslator is None:
            raise ValueError("Translator unavailable")
        translated = GoogleTranslator(source=source_lang, target="en").translate(payload)
        return {
            "translated_text": translated,
            "source_language": source_lang,
            "success": True,
            "error": "",
        }
    except Exception as exc:
        logger.debug("Translation fallback: %s", exc)
        return {
            "translated_text": payload,
            "source_language": source_lang,
            "success": False,
            "error": str(exc),
        }


def analyze_sentiment(text: str) -> dict:
    """Compute deterministic sentiment score from threat lexicon counts."""
    content = (text or "").lower()
    words = content.split()

    negative_high = [
        "attack", "kill", "bomb", "destroy", "hack", "leak", "steal", "exploit",
        "ransom", "terror", "murder", "trafficking", "abuse", "weapon",
    ]
    negative_medium = [
        "fraud", "scam", "fake", "illegal", "dark", "hidden", "anonymous",
        "bypass", "crack", "breach", "phish", "dump", "counterfeit",
    ]
    positive = ["secure", "protect", "defend", "patch", "fix", "legal", "safe", "report"]

    negative_high_count = sum(content.count(term) for term in negative_high)
    negative_medium_count = sum(content.count(term) for term in negative_medium)
    positive_count = sum(content.count(term) for term in positive)

    denominator = max(1.0, len(words) / 100.0)
    score = (negative_high_count * 3 + negative_medium_count * 1 - positive_count * 2) / denominator

    if score > 2.0:
        sentiment = "HOSTILE"
    elif score > 0.5:
        sentiment = "SUSPICIOUS"
    elif score > -0.5:
        sentiment = "NEUTRAL"
    else:
        sentiment = "BENIGN"

    hostile_terms = sorted({term for term in negative_high if term in content})
    return {
        "sentiment": sentiment,
        "score": float(round(score, 3)),
        "negative_high_count": int(negative_high_count),
        "negative_medium_count": int(negative_medium_count),
        "positive_count": int(positive_count),
        "hostile_terms": hostile_terms,
    }


def detect_threat_intent(text: str) -> dict:
    """Detect threat intent categories using phrase matching heuristics."""
    content = (text or "").lower()
    intent_patterns = {
        "PLANNED_ATTACK": ["will attack", "planning to", "going to hack", "next target", "operation", "coordinated", "scheduled", "tomorrow", "next week"],
        "RECRUITMENT": ["looking for", "hiring", "need partner", "join us", "team up", "affiliate", "wanted", "recruit"],
        "DATA_SALE": ["selling", "for sale", "buy now", "price", "stock", "available", "fresh", "bulk", "per unit", "per record"],
        "CREDENTIAL_LEAK": ["dump", "leaked", "exposed", "database", "combo list", "wordlist", "credentials", "login"],
        "EXTORTION": ["pay", "ransom", "deadline", "48 hours", "72 hours", "bitcoin", "monero", "or else", "consequences"],
    }

    intent_hits: dict[str, int] = {}
    for intent, patterns in intent_patterns.items():
        intent_hits[intent] = sum(1 for pat in patterns if pat in content)

    intents_detected = [intent for intent, count in intent_hits.items() if count > 0]
    primary_intent = "UNKNOWN"
    max_hits = 0
    for intent, count in intent_hits.items():
        if count > max_hits:
            max_hits = count
            primary_intent = intent

    if max_hits >= 3:
        confidence = "HIGH"
    elif max_hits >= 1:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    return {
        "intents_detected": intents_detected,
        "primary_intent": primary_intent,
        "intent_confidence": confidence,
    }


def analyze_batch(content_list: list[dict]) -> list[dict]:
    """Analyze up to 10 content items with language, sentiment, and intent enrichment."""
    analyzed: list[dict] = []
    for item in content_list[:10]:
        try:
            base = dict(item)
            content = base.get("content", "")
            lang = detect_language(content)
            analysis_text = content
            translated = False
            if lang.get("language_code") not in {"en", "unknown"}:
                translation = translate_to_english(content, source_lang="auto")
                analysis_text = translation.get("translated_text", content)
                translated = translation.get("success", False)

            sentiment = analyze_sentiment(analysis_text)
            intent = detect_threat_intent(analysis_text)
            base["nlp"] = {
                "language": lang,
                "sentiment": sentiment,
                "intent": intent,
                "translated": translated,
            }
            analyzed.append(base)
        except Exception as exc:
            logger.exception("NLP analyze failure: %s", exc)
            fallback = dict(item)
            fallback["nlp"] = {
                "language": {"language_code": "unknown", "language_name": "Unknown", "confidence": "low"},
                "sentiment": analyze_sentiment(fallback.get("content", "")),
                "intent": {"intents_detected": [], "primary_intent": "UNKNOWN", "intent_confidence": "LOW"},
                "translated": False,
            }
            analyzed.append(fallback)
    return analyzed


def get_nlp_summary(analyzed_results: list[dict]) -> dict:
    """Aggregate NLP outputs into dashboard-friendly summary metrics."""
    languages_detected: dict[str, int] = {}
    sentiment_distribution: dict[str, int] = {}
    intent_counts: dict[str, int] = {}
    translated_count = 0
    hostile_content_count = 0

    for item in analyzed_results:
        nlp = item.get("nlp", {})
        language_name = nlp.get("language", {}).get("language_name", "Unknown")
        sentiment = nlp.get("sentiment", {}).get("sentiment", "NEUTRAL")
        primary_intent = nlp.get("intent", {}).get("primary_intent", "UNKNOWN")

        languages_detected[language_name] = languages_detected.get(language_name, 0) + 1
        sentiment_distribution[sentiment] = sentiment_distribution.get(sentiment, 0) + 1
        intent_counts[primary_intent] = intent_counts.get(primary_intent, 0) + 1

        if nlp.get("translated"):
            translated_count += 1
        if sentiment == "HOSTILE":
            hostile_content_count += 1

    top_intents = [k for k, _ in sorted(intent_counts.items(), key=lambda x: x[1], reverse=True)[:5] if k != "UNKNOWN"]

    return {
        "languages_detected": languages_detected,
        "sentiment_distribution": sentiment_distribution,
        "top_intents": top_intents,
        "translated_count": translated_count,
        "hostile_content_count": hostile_content_count,
    }


def demo_mode() -> list[dict]:
    """Return realistic pre-analyzed NLP demo results."""
    return [
        {
            "title": "Russian attack planning thread",
            "link": "http://ru-threat.onion/post/55",
            "content": "Мы будем атаковать цель завтра.",
            "nlp": {
                "language": {"language_code": "ru", "language_name": "Russian", "confidence": "medium"},
                "sentiment": {
                    "sentiment": "HOSTILE",
                    "score": 2.9,
                    "negative_high_count": 3,
                    "negative_medium_count": 1,
                    "positive_count": 0,
                    "hostile_terms": ["attack", "hack"],
                },
                "intent": {
                    "intents_detected": ["PLANNED_ATTACK"],
                    "primary_intent": "PLANNED_ATTACK",
                    "intent_confidence": "HIGH",
                },
                "translated": True,
            },
        },
        {
            "title": "Arabic data market",
            "link": "http://ar-market.onion/listing/2",
            "content": "بيع قاعدة بيانات جديدة بالجملة",
            "nlp": {
                "language": {"language_code": "ar", "language_name": "Arabic", "confidence": "medium"},
                "sentiment": {
                    "sentiment": "SUSPICIOUS",
                    "score": 1.3,
                    "negative_high_count": 1,
                    "negative_medium_count": 2,
                    "positive_count": 0,
                    "hostile_terms": [],
                },
                "intent": {
                    "intents_detected": ["DATA_SALE"],
                    "primary_intent": "DATA_SALE",
                    "intent_confidence": "MEDIUM",
                },
                "translated": True,
            },
        },
        {
            "title": "Credential list discussion",
            "link": "http://eng-forum.onion/thread/19",
            "content": "New credentials dump exposed from regional vendor.",
            "nlp": {
                "language": {"language_code": "en", "language_name": "English", "confidence": "medium"},
                "sentiment": {
                    "sentiment": "NEUTRAL",
                    "score": 0.2,
                    "negative_high_count": 1,
                    "negative_medium_count": 1,
                    "positive_count": 0,
                    "hostile_terms": [],
                },
                "intent": {
                    "intents_detected": ["CREDENTIAL_LEAK"],
                    "primary_intent": "CREDENTIAL_LEAK",
                    "intent_confidence": "MEDIUM",
                },
                "translated": False,
            },
        },
    ]
