"""Anthropic Claude provider — the default AI Assist backend."""

from __future__ import annotations

from app.app_logger import app_log
from app.config import Config
from app.llm.base import LLMError, LLMProvider

# Short, low-stakes features that may run on ANTHROPIC_FAST_MODEL (for example
# claude-haiku-5-5) when it is set. Reports that people act on (device review,
# change summaries, change planning, PSIRT) always use ANTHROPIC_MODEL.
LIGHT_FEATURES = frozenset(
    {
        "rule_lookup_nl_parse",
        "hygiene_explain_finding",
        "zone_query_explain",
        "host_metrics_ai_summary",
    }
)


def thinking_for(model: str) -> dict | None:
    """The ``thinking`` setting that keeps short narration from spending its
    token limit on up-front thinking, or None for models that don't think by
    default. Sonnet 5.5 rejects "disabled" (its lowest setting is
    "between_tools"); Haiku 5.5 accepts "disabled" at high effort or below."""
    if model.startswith("claude-sonnet-5-5"):
        return {"type": "between_tools"}
    if model.startswith("claude-haiku-5-5"):
        return {"type": "disabled"}
    return None


class ClaudeProvider(LLMProvider):
    def __init__(self) -> None:
        if not Config.ANTHROPIC_API_KEY:
            raise LLMError("ANTHROPIC_API_KEY is not set in .env")
        self._model = Config.ANTHROPIC_MODEL

    def narrate(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        feature: str,
        user: str | None = None,
    ) -> str:
        from app.ai_usage import record_usage
        from app.llm.pricing import estimate_cost

        model = (
            Config.ANTHROPIC_FAST_MODEL
            if Config.ANTHROPIC_FAST_MODEL and feature in LIGHT_FEATURES
            else self._model
        )
        try:
            import anthropic

            client = anthropic.Anthropic(api_key=Config.ANTHROPIC_API_KEY)
            kwargs: dict = {}
            thinking = thinking_for(model)
            if thinking:
                kwargs["thinking"] = thinking
            response = client.messages.create(
                model=model,
                max_tokens=2048,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
                **kwargs,
            )
            text = "".join(
                block.text
                for block in response.content
                if getattr(block, "type", "") == "text"
            )
        except ImportError as exc:
            record_usage(
                provider="claude",
                model=model,
                input_tokens=0,
                output_tokens=0,
                cost_usd=0.0,
                success=False,
                feature=feature,
                user=user,
                error=str(exc),
            )
            raise LLMError("the 'anthropic' package is not installed") from exc
        except Exception as exc:
            record_usage(
                provider="claude",
                model=model,
                input_tokens=0,
                output_tokens=0,
                cost_usd=0.0,
                success=False,
                feature=feature,
                user=user,
                error=str(exc),
            )
            app_log(
                "ERROR", "llm", f"Claude API call failed: {type(exc).__name__}: {exc}"
            )
            raise LLMError(
                f"Claude API call failed ({type(exc).__name__}). Details are in the server log."
            ) from exc

        # Usage/cost tracking is best-effort and isolated from the call's
        # success/failure — a malformed usage object must never turn an
        # already-successful narration into a reported error.
        try:
            input_tokens = int(getattr(response.usage, "input_tokens", 0) or 0)
            output_tokens = int(getattr(response.usage, "output_tokens", 0) or 0)
        except Exception:
            input_tokens = output_tokens = 0
        record_usage(
            provider="claude",
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=estimate_cost("claude", model, input_tokens, output_tokens),
            success=True,
            feature=feature,
            user=user,
        )
        return text
