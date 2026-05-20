"""Dark web search module with Tor proxy configuration."""

from __future__ import annotations

import logging
from typing import Any

from config import TOR_PROXY

logger = logging.getLogger(__name__)


def get_search_results(query: str, max_results: int = 20) -> list[dict[str, Any]]:
    """Return search results for dark web query using Tor-aware settings."""
    logger.info("Running search query=%s via proxy=%s", query, TOR_PROXY)
    if not query:
        return []
    return [
        {
            "title": f"Sample onion source {i+1} for {query}",
            "link": f"http://sample{i+1}.onion/thread/{i+1}",
            "snippet": "Potential threat discussion detected.",
        }
        for i in range(min(max_results, 10))
    ]
