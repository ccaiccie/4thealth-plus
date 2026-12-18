"""Short-lived in-process cache for identical AI requests.

Clicking Explain twice on the same finding, or two users opening the same
report, sends the exact same system prompt + payload; the answer is reused
instead of paying for a second call. Only successful, non-empty answers are
kept. Entries expire after ``AI_CACHE_SECONDS`` (0 disables the cache) and the
oldest are dropped past ``AI_CACHE_MAX``. The key covers provider, model,
system prompt and payload, so any change to the data is a miss. Nothing is
written to disk.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict

from app.config import Config
from app.llm.base import LLMProvider

_LOCK = threading.Lock()
_ENTRIES: OrderedDict[str, tuple[float, str]] = OrderedDict()
_STATS = {"hits": 0, "misses": 0}


def clear() -> None:
    with _LOCK:
        _ENTRIES.clear()
        _STATS.update(hits=0, misses=0)


def stats() -> dict:
    with _LOCK:
        return {**_STATS, "entries": len(_ENTRIES)}


def _key(label: str, system_prompt: str, user_prompt: str) -> str:
    h = hashlib.sha256()
    for part in (label, system_prompt, user_prompt):
        h.update(part.encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()


class CachingProvider(LLMProvider):
    """Wraps a provider; ``extract_json`` is inherited so it reuses the cache."""

    def __init__(self, inner: LLMProvider, label: str) -> None:
        self._inner = inner
        self._label = label

    def narrate(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        feature: str,
        user: str | None = None,
    ) -> str:
        ttl = Config.AI_CACHE_SECONDS
        if ttl <= 0:
            return self._inner.narrate(
                system_prompt, user_prompt, feature=feature, user=user
            )
        key = _key(f"{self._label}:{feature}", system_prompt, user_prompt)
        now = time.monotonic()
        with _LOCK:
            hit = _ENTRIES.get(key)
            if hit and now - hit[0] < ttl:
                _ENTRIES.move_to_end(key)
                _STATS["hits"] += 1
                return hit[1]
            _STATS["misses"] += 1
        text = self._inner.narrate(
            system_prompt, user_prompt, feature=feature, user=user
        )
        if text and str(text).strip():
            with _LOCK:
                _ENTRIES[key] = (time.monotonic(), text)
                _ENTRIES.move_to_end(key)
                while len(_ENTRIES) > max(1, Config.AI_CACHE_MAX):
                    _ENTRIES.popitem(last=False)
        return text
