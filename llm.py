"""LLM wrapper utilities for D-OSINT."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

PRESET_PROMPTS: dict[str, str] = {
    "Dark Web Threat Intel": "Analyze dark web findings and produce threat intelligence summary.",
    "Breach Triage": "Prioritize data breach signals and likely impacted entities.",
}


class _StubLLM:
    """Simple fallback LLM implementation for offline and demo operation."""

    def invoke(self, prompt: str) -> str:
        """Return a deterministic fallback summary."""
        return f"[SUMMARY] LLM unavailable. Prompt length={len(prompt)}"


def get_llm(model: str) -> Any:
    """Return an LLM client for the selected model."""
    logger.info("Resolving LLM client for model=%s", model)
    return _StubLLM()


def refine_query(query: str, model: str = "demo") -> str:
    """Refine the user query into a threat-intel focused search phrase."""
    if not query:
        return ""
    return " ".join(query.split())


def filter_results(results: list[dict], model: str = "demo") -> list[dict]:
    """Filter low-information results with a lightweight deterministic rule."""
    filtered: list[dict] = []
    for item in results:
        title = item.get("title", "")
        link = item.get("link", "")
        if title or link:
            filtered.append(item)
    return filtered


def generate_summary(query: str, findings: list[dict], model: str = "demo", preset: str = "Dark Web Threat Intel") -> str:
    """Generate a textual summary from findings."""
    lines = [
        "## INTELLIGENCE FINDINGS",
        "",
        f"Query: {query}",
        f"Preset: {preset}",
        f"Sources analyzed: {len(findings)}",
    ]
    for idx, item in enumerate(findings[:5], start=1):
        lines.append(f"{idx}. {item.get('title', 'Untitled')} | {item.get('link', '')}")
    return "\n".join(lines)
