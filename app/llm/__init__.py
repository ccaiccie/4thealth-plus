"""Multi-provider LLM narration for AI-assisted Rule Validation.

The LLM here never computes a verdict — app.planner.engine.plan_change()
already has. This package only turns that structured result into
human-readable prose (report + peer-review package text) via a single
completion call, using whichever provider is configured in AI_PROVIDER.
"""

from __future__ import annotations

from app.config import Config
from app.llm.base import LLMError, LLMProvider

__all__ = ["LLMError", "LLMProvider", "get_provider"]


def get_provider() -> LLMProvider:
    """Return the configured LLM provider; identical requests are cached."""
    from app.llm.cache import CachingProvider

    inner, label = _build_provider()
    return CachingProvider(inner, label)


def _build_provider() -> tuple[LLMProvider, str]:
    if Config.DEMO_MODE:
        raise LLMError("Demo mode: AI Assist is disabled.")
    provider = (Config.AI_PROVIDER or "claude").lower()
    if provider == "claude":
        from app.llm.claude_provider import ClaudeProvider

        label = f"claude:{Config.ANTHROPIC_MODEL}:{Config.ANTHROPIC_FAST_MODEL}"
        return ClaudeProvider(), label
    if provider == "codex":
        from app.llm.codex_provider import CodexProvider

        return CodexProvider(), f"codex:{Config.OPENAI_MODEL}"
    if provider == "ollama":
        from app.llm.ollama_provider import OllamaProvider

        return OllamaProvider(), f"ollama:{Config.OLLAMA_MODEL}"
    raise LLMError(
        f"Unknown AI_PROVIDER {provider!r} — expected claude, codex, or ollama"
    )
