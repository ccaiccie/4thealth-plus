import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ci")
sys.path.insert(0, str(Path(__file__).parent.parent))


@pytest.fixture(autouse=True)
def _isolate_tsuite_revocation_env(monkeypatch):
    """app/config.py runs load_dotenv() at import, so a developer's real .env
    (which may set the 4tSuite revocation variables) would otherwise leak into
    every test and silently turn the revocation checker on."""
    for name in (
        "TSUITE_REVOCATIONS_URL",
        "TSUITE_REVOCATIONS_TOKEN",
        "TSUITE_REVOCATIONS_VERIFY_TLS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_network_lookup_flag(monkeypatch):
    """app/config.py runs load_dotenv() at import, so a developer .env with
    NETWORK_LOOKUP_CACHE=true would send every Network Lookup test down the
    cached path. Tests of the cache set the flag themselves."""
    from app.config import Config

    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", False, raising=False)


@pytest.fixture(autouse=True)
def _reset_inventory_counters():
    """inventory's hit/fallback counters are process-global; a test asserting
    ``fallbacks == 0`` would otherwise inherit earlier tests' fallbacks."""
    from app import inventory

    inventory.reset_counters()


@pytest.fixture(autouse=True)
def _isolate_collector_db(tmp_path, monkeypatch):
    """FMG metrics flush to the shared collector store from FMGClient._post, so
    no test may touch the project-root collector_state.db."""
    monkeypatch.setenv("COLLECTOR_DB_PATH", str(tmp_path / "collector_state_test.db"))
    # Synchronous flushes: a background writer thread could outlive the test and
    # write after the per-test DB path is gone. Tests of async behavior opt in.
    from app import fmg_metrics, inventory_store

    monkeypatch.setattr(fmg_metrics, "_flush_async", False)
    # The "schema created" memo is keyed by DB path and outlives the file when a
    # test removes it or a stray background thread re-creates it empty, which
    # then fails later tests with "no such table".
    with inventory_store._ready_lock:
        inventory_store._ready.clear()


@pytest.fixture(autouse=True)
def _isolate_llm_and_ai_usage(request, tmp_path, monkeypatch):
    """No test may call a real LLM or write the project-root ai_usage.db.
    Tests that need a provider patch app.llm.get_provider themselves (after
    this fixture runs, so theirs wins); ai_usage tests set their own _DB_PATH."""
    import app.llm as llm
    from app import ai_usage
    from app.llm.base import LLMError

    def _disabled():
        raise LLMError("LLM disabled in tests")

    # test_llm_providers exercises the real factory (it only builds objects).
    if request.module.__name__.rsplit(".", 1)[-1] != "test_llm_providers":
        monkeypatch.setattr(llm, "get_provider", _disabled)
    monkeypatch.setattr(ai_usage, "_DB_PATH", tmp_path / "ai_usage_isolated.db")


@pytest.fixture
def app_ctx():
    from app import create_app

    app = create_app(test_config={"TESTING": True})
    with app.app_context():
        yield app
