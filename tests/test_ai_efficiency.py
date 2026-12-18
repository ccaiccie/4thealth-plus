"""AI efficiency: identical-request cache, optional fast model, compact JSON."""

import json
from unittest.mock import MagicMock, patch

import pytest

from app.config import Config
from app.llm import cache
from app.llm.base import LLMProvider


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch):
    cache.clear()
    monkeypatch.setattr(Config, "AI_CACHE_SECONDS", 600)
    monkeypatch.setattr(Config, "AI_CACHE_MAX", 256)
    yield
    cache.clear()


class _Counting(LLMProvider):
    def __init__(self, reply="answer"):
        self.calls = 0
        self.reply = reply

    def narrate(self, system_prompt, user_prompt, *, feature, user=None):
        self.calls += 1
        return self.reply


def _wrap(inner):
    return cache.CachingProvider(inner, "t")


def test_identical_request_is_served_from_cache():
    inner = _Counting()
    p = _wrap(inner)
    assert p.narrate("s", "u", feature="f") == "answer"
    assert p.narrate("s", "u", feature="f", user="someone-else") == "answer"
    assert inner.calls == 1
    assert cache.stats()["hits"] == 1


def test_changed_payload_or_prompt_is_a_miss():
    inner = _Counting()
    p = _wrap(inner)
    p.narrate("s", "u1", feature="f")
    p.narrate("s", "u2", feature="f")
    p.narrate("s2", "u1", feature="f")
    assert inner.calls == 3


def test_zero_ttl_disables_cache(monkeypatch):
    monkeypatch.setattr(Config, "AI_CACHE_SECONDS", 0)
    inner = _Counting()
    p = _wrap(inner)
    p.narrate("s", "u", feature="f")
    p.narrate("s", "u", feature="f")
    assert inner.calls == 2


def test_expired_entry_is_refetched(monkeypatch):
    inner = _Counting()
    p = _wrap(inner)
    p.narrate("s", "u", feature="f")
    monkeypatch.setattr(Config, "AI_CACHE_SECONDS", 1)
    with patch("app.llm.cache.time.monotonic", return_value=10**9):
        p.narrate("s", "u", feature="f")
    assert inner.calls == 2


def test_errors_and_blank_answers_are_not_cached():
    class Boom(_Counting):
        def narrate(self, *a, **k):
            self.calls += 1
            raise RuntimeError("provider down")

    boom = Boom()
    p = _wrap(boom)
    for _ in range(2):
        with pytest.raises(RuntimeError):
            p.narrate("s", "u", feature="f")
    assert boom.calls == 2

    blank = _Counting(reply="  ")
    q = _wrap(blank)
    q.narrate("s", "u", feature="f")
    q.narrate("s", "u", feature="f")
    assert blank.calls == 2


def test_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(Config, "AI_CACHE_MAX", 3)
    p = _wrap(_Counting())
    for i in range(10):
        p.narrate("s", f"u{i}", feature="f")
    assert cache.stats()["entries"] == 3


def test_extract_json_goes_through_the_cache():
    inner = _Counting(reply='{"a": 1}')
    p = _wrap(inner)
    assert p.extract_json("s", "u", feature="f") == {"a": 1}
    assert p.extract_json("s", "u", feature="f") == {"a": 1}
    assert inner.calls == 1


# ---- fast model ------------------------------------------------------------


def _model_used(monkeypatch, feature, fast="claude-haiku-5-5"):
    monkeypatch.setattr(Config, "ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(Config, "ANTHROPIC_MODEL", "claude-sonnet-5-5")
    monkeypatch.setattr(Config, "ANTHROPIC_FAST_MODEL", fast)
    from app.llm.claude_provider import ClaudeProvider

    resp = MagicMock(
        content=[MagicMock(type="text", text="ok")],
        usage=MagicMock(input_tokens=1, output_tokens=1),
    )
    client = MagicMock()
    client.messages.create.return_value = resp
    with (
        patch("anthropic.Anthropic", return_value=client),
        patch("app.ai_usage.record_usage") as rec,
    ):
        ClaudeProvider().narrate("s", "u", feature=feature)
    return client.messages.create.call_args.kwargs, rec.call_args.kwargs


def test_light_feature_uses_the_fast_model_when_set(monkeypatch):
    kw, rec = _model_used(monkeypatch, "rule_lookup_nl_parse")
    assert kw["model"] == "claude-haiku-5-5"
    assert kw["thinking"] == {"type": "disabled"}
    assert rec["model"] == "claude-haiku-5-5"


def test_reports_stay_on_the_main_model(monkeypatch):
    kw, rec = _model_used(monkeypatch, "device_review_summary")
    assert kw["model"] == "claude-sonnet-5-5"
    assert kw["thinking"] == {"type": "between_tools"}
    assert rec["model"] == "claude-sonnet-5-5"


def test_no_fast_model_means_no_change(monkeypatch):
    kw, _ = _model_used(monkeypatch, "rule_lookup_nl_parse", fast="")
    assert kw["model"] == "claude-sonnet-5-5"


# ---- compact JSON ----------------------------------------------------------


def test_narrate_payload_sends_compact_json(monkeypatch):
    sent = {}

    class P(LLMProvider):
        def narrate(self, system_prompt, user_prompt, *, feature, user=None):
            sent["u"] = user_prompt
            return "ok"

    monkeypatch.setattr("app.llm.get_provider", lambda: P())
    from app.ai_narrate import narrate_payload

    payload = {"a": [1, 2], "b": {"c": "x"}}
    narrate_payload("sys", payload, feature="f")
    assert sent["u"] == '{"a":[1,2],"b":{"c":"x"}}'
    assert json.loads(sent["u"]) == payload
