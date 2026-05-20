"""Application configuration loader for D-OSINT."""

from __future__ import annotations

import os
from dotenv import load_dotenv

load_dotenv()


def _clean_env(key: str, default: str = "") -> str:
    """Return a stripped environment variable value."""
    return os.getenv(key, default).strip()


OPENAI_API_KEY = _clean_env("OPENAI_API_KEY", "")
ANTHROPIC_API_KEY = _clean_env("ANTHROPIC_API_KEY", "")
GOOGLE_API_KEY = _clean_env("GOOGLE_API_KEY", "")
OPENROUTER_API_KEY = _clean_env("OPENROUTER_API_KEY", "")
TOR_PROXY = _clean_env("TOR_PROXY", "socks5h://127.0.0.1:9050")

DEMO_MODE = _clean_env("DEMO_MODE", "false").lower() == "true"
ALERT_EMAIL = _clean_env("ALERT_EMAIL", "")
WATCHLIST_PATH = _clean_env("WATCHLIST_PATH", "data/watchlists/default_watchlist.json")
