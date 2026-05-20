"""Alert management utilities for threat notification workflows."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

ALERT_PATH = Path("data/alerts/alerts.json")
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def load_alerts() -> list[dict]:
    """Load persisted alerts from alerts storage."""
    try:
        if not ALERT_PATH.exists():
            return []
        return json.loads(ALERT_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.exception("Failed to load alerts: %s", exc)
        return []


def save_alerts(alerts: list[dict]) -> bool:
    """Save alerts list to disk."""
    try:
        ALERT_PATH.parent.mkdir(parents=True, exist_ok=True)
        ALERT_PATH.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
        return True
    except Exception as exc:
        logger.exception("Failed to save alerts: %s", exc)
        return False


def create_alert(query: str, scored_result: dict, intent: str = "UNKNOWN") -> dict:
    """Create an alert dictionary for scored results at MEDIUM and above."""
    score_obj = scored_result.get("threat_score", scored_result)
    score = int(score_obj.get("score", 0))
    if score < 40:
        return {}

    severity = score_obj.get("severity", "LOW")
    return {
        "alert_id": uuid.uuid4().hex[:8],
        "timestamp": datetime.utcnow().isoformat(),
        "query": query,
        "severity": severity,
        "severity_color": score_obj.get("severity_color", "#555555"),
        "matched_content": str(scored_result.get("content", ""))[:200],
        "source_url": scored_result.get("link", ""),
        "threat_score": score,
        "matched_keywords": score_obj.get("matched_keywords", []),
        "intent": intent,
        "status": "NEW",
        "notes": "",
    }


def process_results_for_alerts(query: str, scored_results: list[dict], min_severity: str = "MEDIUM") -> list[dict]:
    """Create and persist alerts for results meeting severity threshold."""
    threshold = SEVERITY_ORDER.get(min_severity, 2)
    new_alerts: list[dict] = []

    for result in scored_results:
        score_obj = result.get("threat_score", result)
        severity = score_obj.get("severity", "LOW")
        if SEVERITY_ORDER.get(severity, 0) < threshold:
            continue
        intent = result.get("nlp", {}).get("intent", {}).get("primary_intent", "UNKNOWN")
        alert = create_alert(query, result, intent=intent)
        if alert:
            new_alerts.append(alert)

    if new_alerts:
        existing = load_alerts()
        save_alerts(existing + new_alerts)
    return new_alerts


def get_alert_stats(alerts: list[dict]) -> dict:
    """Aggregate status and severity metrics for alert center widgets."""
    return {
        "total": len(alerts),
        "new": sum(1 for a in alerts if a.get("status") == "NEW"),
        "critical": sum(1 for a in alerts if a.get("severity") == "CRITICAL"),
        "high": sum(1 for a in alerts if a.get("severity") == "HIGH"),
        "acknowledged": sum(1 for a in alerts if a.get("status") == "ACKNOWLEDGED"),
        "escalated": sum(1 for a in alerts if a.get("status") == "ESCALATED"),
        "resolved": sum(1 for a in alerts if a.get("status") == "RESOLVED"),
    }


def _update_alert_status(alert_id: str, status: str, notes: str = "") -> bool:
    """Update status for a single alert ID and persist changes."""
    alerts = load_alerts()
    updated = False
    for alert in alerts:
        if alert.get("alert_id") == alert_id:
            alert["status"] = status
            if notes:
                merged = f"{alert.get('notes', '')} {notes}".strip()
                alert["notes"] = merged
            updated = True
            break
    return save_alerts(alerts) if updated else False


def acknowledge_alert(alert_id: str) -> bool:
    """Mark alert as ACKNOWLEDGED."""
    return _update_alert_status(alert_id, "ACKNOWLEDGED")


def escalate_alert(alert_id: str, notes: str = "") -> bool:
    """Mark alert as ESCALATED and append notes."""
    return _update_alert_status(alert_id, "ESCALATED", notes)


def resolve_alert(alert_id: str) -> bool:
    """Mark alert as RESOLVED."""
    return _update_alert_status(alert_id, "RESOLVED")


def get_recent_alerts(n: int = 10, severity_filter: str = None) -> list[dict]:
    """Return recent alerts optionally filtered by severity."""
    alerts = load_alerts()
    if severity_filter:
        alerts = [a for a in alerts if a.get("severity") == severity_filter]
    alerts.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return alerts[:n]


def demo_mode() -> list[dict]:
    """Return realistic sample alerts for offline demonstrations."""
    now = datetime.utcnow().isoformat()
    return [
        {
            "alert_id": "a1c9d001",
            "timestamp": now,
            "query": "aadhaar leak marketplace",
            "severity": "CRITICAL",
            "severity_color": "#ff003c",
            "matched_content": "Aadhaar database leak with 4M records listed for sale.",
            "source_url": "http://leakxindia.onion/listing/445",
            "threat_score": 96,
            "matched_keywords": ["aadhaar leak", "database", "for sale"],
            "intent": "DATA_SALE",
            "status": "NEW",
            "notes": "",
        },
        {
            "alert_id": "b2e8f102",
            "timestamp": now,
            "query": "india ransomware targeting",
            "severity": "HIGH",
            "severity_color": "#ff6b35",
            "matched_content": "Ransomware affiliate targeting Indian manufacturing orgs.",
            "source_url": "http://ransomops.onion/post/21",
            "threat_score": 78,
            "matched_keywords": ["ransomware", "india"],
            "intent": "EXTORTION",
            "status": "NEW",
            "notes": "",
        },
        {
            "alert_id": "c3f7a203",
            "timestamp": now,
            "query": "police database breach",
            "severity": "HIGH",
            "severity_color": "#ff6b35",
            "matched_content": "Thread references police database access and leaked dump.",
            "source_url": "http://opsforum.onion/thread/880",
            "threat_score": 70,
            "matched_keywords": ["police database", "leak"],
            "intent": "CREDENTIAL_LEAK",
            "status": "ACKNOWLEDGED",
            "notes": "Under triage by investigator.",
        },
        {
            "alert_id": "d4a6b304",
            "timestamp": now,
            "query": "credit card dump india",
            "severity": "MEDIUM",
            "severity_color": "#ffd60a",
            "matched_content": "Seller posted Indian card dump and CVV lot.",
            "source_url": "http://carddumpin.onion/lot/91",
            "threat_score": 55,
            "matched_keywords": ["credit card dump", "cvv"],
            "intent": "DATA_SALE",
            "status": "NEW",
            "notes": "",
        },
        {
            "alert_id": "e5b5c405",
            "timestamp": now,
            "query": "fake passport marketplace",
            "severity": "MEDIUM",
            "severity_color": "#ffd60a",
            "matched_content": "Marketplace ad for fake passport packages.",
            "source_url": "http://forgedocs.onion/item/9",
            "threat_score": 52,
            "matched_keywords": ["fake passport"],
            "intent": "DATA_SALE",
            "status": "ESCALATED",
            "notes": "Linked to prior transnational case.",
        },
    ]
