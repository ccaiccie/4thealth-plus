"""Collector routing-table refresh for Network Lookup."""

import threading

import pytest

from app import boot_warmup, inventory, route_cache, route_store
from app.config import Config
from app.fmg_client import FMGError


class FakeClient:
    """Stands in for FMGClient: ``routes`` maps device -> list, or an Exception."""

    def __init__(self, fleet, routes):
        self.fleet = fleet  # adom -> [device records]
        self.routes = routes
        self.calls = []
        self._lock = threading.Lock()

    def get_device_routes_strict(self, adom, device):
        with self._lock:
            self.calls.append((adom, device))
        value = self.routes[device]
        if isinstance(value, Exception):
            raise value
        return value


@pytest.fixture(autouse=True)
def _cfg(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", True)
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", True)
    monkeypatch.setattr(Config, "NETWORK_ROUTES_MAX_ROUTES", 50000)
    monkeypatch.setattr(Config, "NETWORK_ROUTES_WORKERS", 2)


def _wire(monkeypatch, fleet, routes, failing_adoms=()):
    client = FakeClient(fleet, routes)
    monkeypatch.setattr(inventory, "adoms", lambda c: [{"name": a} for a in fleet])

    def devices(c, adom):
        if adom in failing_adoms:
            raise FMGError("denied", code=-11)
        return fleet[adom]

    monkeypatch.setattr(inventory, "devices", devices)
    return client


def _r(prefix="10.0.0.0/8", **extra):
    return {"ip_mask": prefix, "vdom": "root", "type": "static", **extra}


def test_refresh_stores_trimmed_routes_for_online_devices(monkeypatch):
    client = _wire(
        monkeypatch,
        {"A": [{"name": "fw1", "conn_status": 1}, {"name": "fw2"}]},
        {"fw1": [_r(uptime="3d", metric=5)], "fw2": []},
    )
    result = route_cache.refresh(client)
    assert result["devices"] == 2 and result["ok"] == 2 and result["failed"] == 0
    got = route_store.get_adom("A")
    assert got["fw1"]["value"] == [
        route_store.trim_route(_r())
    ]  # uptime/metric dropped
    assert got["fw2"]["value"] == []  # empty table is a real answer


def test_offline_device_is_not_queried_and_keeps_old_routes(monkeypatch):
    route_store.put_routes("A", "fw1", [_r("10.1.0.0/16")])
    client = _wire(
        monkeypatch,
        {"A": [{"name": "fw1", "conn_status": 2}, {"name": "fw2", "conn_status": 1}]},
        {"fw1": [], "fw2": [_r()]},
    )
    result = route_cache.refresh(client)
    assert result["offline_skipped"] == 1
    assert ("A", "fw1") not in client.calls
    assert route_store.get_adom("A")["fw1"]["value"] == [_r("10.1.0.0/16")]


def test_unparseable_conn_status_counts_as_offline():
    assert route_cache.is_online({"conn_status": "weird"}) is False
    assert route_cache.is_online({}) is True
    assert route_cache.is_online({"conn_status": "1"}) is True


def test_failed_read_keeps_previous_table_and_records_error(monkeypatch):
    route_store.put_routes("A", "fw1", [_r("10.5.0.0/16")])
    client = _wire(
        monkeypatch,
        {"A": [{"name": "fw1"}, {"name": "fw2"}]},
        {"fw1": FMGError("No tunnel 80"), "fw2": [_r()]},
    )
    result = route_cache.refresh(client)
    assert result["failed"] == 1 and result["ok"] == 1
    row = route_store.get_adom("A")["fw1"]
    assert row["status"] == "unreachable" and "No tunnel 80" in row["error"]
    assert row["value"] == [_r("10.5.0.0/16")]
    assert route_store.get_adom("A")["fw2"]["status"] == "ok"


def test_oversized_table_is_cut_and_flagged_truncated(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_ROUTES_MAX_ROUTES", 3)
    client = _wire(
        monkeypatch,
        {"A": [{"name": "fw1"}]},
        {"fw1": [_r(f"10.{i}.0.0/16") for i in range(10)]},
    )
    result = route_cache.refresh(client)
    assert result["truncated"] == 1
    row = route_store.get_adom("A")["fw1"]
    assert row["truncated"] is True and len(row["value"]) == 3


def test_departed_devices_and_adoms_are_removed(monkeypatch):
    route_store.put_routes("A", "gone", [])
    route_store.put_routes("OLD", "x", [])
    client = _wire(monkeypatch, {"A": [{"name": "fw1"}]}, {"fw1": []})
    route_cache.refresh(client)
    assert set(route_store.get_adom("A")) == {"fw1"}
    assert route_store.get_adom("OLD") == {}


def test_failed_adom_listing_keeps_that_adoms_routes_and_others_proceed(monkeypatch):
    route_store.put_routes("Bad", "fwb", [_r("10.7.0.0/16")])
    client = _wire(
        monkeypatch,
        {"Good": [{"name": "fw1"}], "Bad": []},
        {"fw1": [_r()]},
        failing_adoms={"Bad"},
    )
    route_cache.refresh(client)
    assert "fw1" in route_store.get_adom("Good")
    assert "fwb" in route_store.get_adom("Bad")


def test_forti_system_adoms_are_ignored(monkeypatch):
    client = _wire(
        monkeypatch,
        {"FortiManager_Managed_Devices": [{"name": "x"}], "A": [{"name": "fw1"}]},
        {"x": [], "fw1": []},
    )
    route_cache.refresh(client)
    assert client.calls == [("A", "fw1")]


def test_refresh_is_single_flight():
    assert route_cache._running.acquire(blocking=False)
    try:
        assert route_cache.refresh(object()) == {"skipped": True}
    finally:
        route_cache._running.release()


def test_scheduler_not_registered_unless_both_flags_on(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", False)
    assert route_cache.init_scheduler(object()) is False
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", True)
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", False)
    assert route_cache.init_scheduler(object()) is False


def test_registered_job_and_boot_priority(monkeypatch):
    added, deferred = [], []

    class FakeSched:
        def add_job(self, **kw):
            added.append((kw["id"], kw["minutes"]))

        def start(self):
            pass

    monkeypatch.setattr(Config, "NETWORK_ROUTES_REFRESH_MINUTES", 20)
    monkeypatch.setattr(route_cache, "_make_scheduler", lambda: FakeSched())
    monkeypatch.setattr(
        boot_warmup,
        "defer",
        lambda name, fn, priority: deferred.append((name, priority)),
    )
    assert route_cache.init_scheduler(object()) is True
    assert added == [("network_routes", 20)]
    assert deferred == [("route_cache", 3)]
