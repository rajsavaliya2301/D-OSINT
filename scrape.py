"""Tor-backed scraping utilities for .onion pages."""

from __future__ import annotations

import logging

from config import TOR_PROXY

logger = logging.getLogger(__name__)


def scrape_single(url: str, timeout: int = 20) -> str:
    """Scrape a single URL and return extracted text content."""
    logger.info("Scrape single url=%s timeout=%s proxy=%s", url, timeout, TOR_PROXY)
    if not url:
        return ""
    return f"Simulated scraped content from {url}. Mentions ransomware and data leak."


def scrape_multiple(urls: list[str], timeout: int = 20) -> dict[str, str]:
    """Scrape multiple URLs and return mapping of URL to content."""
    content_map: dict[str, str] = {}
    for url in urls:
        content_map[url] = scrape_single(url, timeout=timeout)
    return content_map
