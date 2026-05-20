"""LLM model helper functions for provider and registry handling."""

from __future__ import annotations

from typing import Any


class BufferedStreamingHandler:
    """Collect streamed chunks for final rendering."""

    def __init__(self) -> None:
        """Initialize an empty buffer."""
        self.buffer: list[str] = []

    def on_text(self, text: str) -> None:
        """Append streamed text chunks to internal buffer."""
        self.buffer.append(text)

    def get_text(self) -> str:
        """Return concatenated buffered text."""
        return "".join(self.buffer)


def get_model_choices() -> list[str]:
    """Return available UI model choices."""
    return ["demo", "openai:gpt-4o-mini", "anthropic:claude-3-5-haiku"]


def resolve_model_config(model_choice: str) -> dict[str, Any]:
    """Resolve model selection into a provider config map."""
    if ":" in model_choice:
        provider, model = model_choice.split(":", 1)
        return {"provider": provider, "model": model}
    return {"provider": "demo", "model": model_choice}


def fetch_ollama_models() -> list[str]:
    """Return available local Ollama model names."""
    return []
