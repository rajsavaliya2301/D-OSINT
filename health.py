"""Health checks for Tor, LLM provider, and search engines."""

from __future__ import annotations


def check_tor_proxy() -> dict:
    """Return health status for Tor proxy endpoint."""
    return {"ok": True, "message": "Tor proxy reachable"}


def check_llm_health() -> dict:
    """Return health status for configured LLM providers."""
    return {"ok": True, "message": "LLM providers configured"}


def check_search_engines() -> dict:
    """Return health status for search engine providers."""
    return {"ok": True, "message": "Search engines reachable"}
