"""Live and cached data collectors for Network Lookup."""

from datetime import UTC, datetime, timedelta

import pytest

from app import network_lookup, route_store, snapshot_store
from app import network_lookup_data as nld
from app.config import Config


def _iface(name="port1", ip="10.20.30.1 255.255.255.0", vdom="root"):
    return {"name": name, "ip": ip, "vdom": vdom, "status": "up"}


def _route(prefix="10.99.0.0/16", **extra):
    return {"ip_mask": prefix, "vdom": "root", "type": "static", **extra}


QUERY = network_lookup.parse_network("10.20.30.0/24")[0]


def _report(collected):
    return network_lookup.build_report(QUERY, collected.results, collected.warnings)


@pytest.fixture(autouse=True)
def _cfg(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", True)
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", True)
    monkeypatch.setattr(Config, "NETWORK_ROUTES_MAX_AGE_MINUTES", 90)


class FakeLive:
    def __init__(self, data):
        self.data = data  # device -> (interfaces, routes) or Exception
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_device_interfaces_strict(self, adom, device):
        self.calls.append(("if", device))
        v = self.data[device]
        if isinstance(v, Exception):
            raise v
        return v[0]

    def get_device_routes_strict(self, adom, device):
        self.calls.append(("rt", device))
        v = self.data[device]
        if isinstance(v, Exception):
            raise v
        return v[1]


def _store(adom, device, ifaces=None, routes=None):
    if ifaces is not None:
        snapshot_store.put_keys(adom, device, {"interfaces": ifaces})
    if routes is not None:
        route_store.put_routes(adom, device, routes)


# ── cached ────────────────────────────────────────────────────────────────────


def test_cached_equals_live_for_same_data(monkeypatch):
    data = {
        "fw1": ([_iface()], [_route()]),
        "fw2": ([_iface("p", "10.5.0.1 255.255.0.0")], [_route("10.20.30.0/24")]),
    }
    devices = [{"name": "fw1"}, {"name": "fw2"}]
    monkeypatch.setattr(nld, "_make_client", lambda: FakeLive(data))
    live = nld.collect_live("A", devices)
    for name, (ifs, rts) in data.items():
        _store("A", name, ifs, rts)
    cached = nld.collect_cached("A", devices)
    assert _report(cached) == _report(live)
    assert _report(cached)["owner_devices"] == ["fw1"]


def test_cached_makes_no_fmg_call(monkeypatch):
    def boom():
        raise AssertionError("cache mode must not call FortiManager")

    monkeypatch.setattr(nld, "_make_client", boom)
    _store("A", "fw1", [_iface()], [_route()])
    out = nld.collect_cached("A", [{"name": "fw1"}])
    assert out.results[0]["interfaces"] and out.results[0]["routes"] is not None


def test_stale_routes_are_partial_not_no_match():
    _store("A", "fw1", [_iface("p", "10.5.0.1 255.255.0.0")], [_route()])
    snapshot_store.put_keys("A", "fw2", {"interfaces": [_iface()]})
    route_store.put_routes("A", "fw2", [_route()])
    import app.route_store as rs

    # age the routes beyond max age
    with rs._conn(write=True) as c:
        c.execute(
            "UPDATE device_routes SET collected_at='2000-01-01T00:00:00+00:00' "
            "WHERE device='fw2'"
        )
        c.commit()
    out = nld.collect_cached("A", [{"name": "fw1"}, {"name": "fw2"}])
    by = {r["device"]: r for r in out.results}
    assert by["fw2"]["routes"] is None and "routes" in by["fw2"]["error"]
    assert by["fw2"]["interfaces"] is not None
    rep = _report(out)
    assert [p["device"] for p in rep["partial_devices"]] == ["fw2"]
    assert rep["checked"] == 1  # fw2 is not counted as checked


def test_never_captured_device_is_unknown_not_no_match():
    out = nld.collect_cached("A", [{"name": "fw1"}])
    rep = _report(out)
    assert [u["device"] for u in rep["unknown_devices"]] == ["fw1"]
    assert (
        "no recent cached interfaces or routes" in rep["unknown_devices"][0]["reason"]
    )
    assert rep["checked"] == 0 and out.as_of is None


def test_stale_interfaces_are_not_used(monkeypatch):
    _store("A", "fw1", [_iface()], [_route()])
    monkeypatch.setattr(snapshot_store, "max_age_seconds", lambda: -1.0)
    out = nld.collect_cached("A", [{"name": "fw1"}])
    assert out.results[0]["interfaces"] is None
    assert out.results[0]["routes"] is not None


def test_unreadable_stores_make_every_device_unknown_without_raising(monkeypatch):
    def bad(*a, **k):
        raise snapshot_store.SnapshotStoreError("locked")

    monkeypatch.setattr(snapshot_store, "get_keys", bad)
    monkeypatch.setattr(route_store, "get_adom", bad)
    out = nld.collect_cached("A", [{"name": "fw1"}, {"name": "fw2"}])
    rep = _report(out)
    assert len(rep["unknown_devices"]) == 2 and rep["checked"] == 0


def test_offline_device_is_not_read_and_reported_offline():
    _store("A", "fw1", [_iface()], [_route()])
    out = nld.collect_cached("A", [{"name": "fw1", "conn_status": 2}])
    assert out.results[0]["offline"] is True
    assert _report(out)["unknown_devices"][0]["reason"] == "offline in FortiManager"


def test_empty_cached_routing_table_is_a_real_answer():
    _store("A", "fw1", [_iface()], [])
    out = nld.collect_cached("A", [{"name": "fw1"}])
    assert out.results[0]["routes"] == [] and out.results[0]["error"] is None
    assert _report(out)["checked"] == 1


def test_truncated_routes_add_a_warning_but_keep_data():
    _store("A", "fw1", [_iface()])
    route_store.put_routes("A", "fw1", [_route()], truncated=True)
    out = nld.collect_cached("A", [{"name": "fw1"}])
    assert out.results[0]["routes"] == [_route()]
    assert len(out.warnings) == 1 and "fw1" in out.warnings[0]
    assert out.warnings[0] in _report(out)["warnings"]


def test_as_of_is_the_oldest_value_used_and_per_device():
    _store("A", "fw1", [_iface()], [_route()])
    _store("A", "fw2", [_iface()], [_route()])
    older = (datetime.now(UTC) - timedelta(hours=5)).isoformat()
    with snapshot_store._conn(write=True) as c:
        c.execute(
            "UPDATE device_snapshot SET collected_at=? WHERE device='fw1'", (older,)
        )
        c.commit()
    out = nld.collect_cached("A", [{"name": "fw1"}, {"name": "fw2"}])
    assert out.device_as_of["fw1"] == older
    assert out.device_as_of["fw2"] > out.device_as_of["fw1"]
    assert out.as_of == older


def test_ha_flag_and_nameless_devices():
    _store("A", "fw1", [_iface()], [_route()])
    out = nld.collect_cached("A", [{"name": "fw1", "ha_slave": [{}]}, {"name": ""}])
    assert len(out.results) == 1 and out.results[0]["ha"] is True


# ── live ──────────────────────────────────────────────────────────────────────


def test_live_marks_failures_as_unknown_or_partial(monkeypatch):
    data = {
        "ok": ([_iface()], []),
        "dead": RuntimeError("No tunnel 80"),
    }
    monkeypatch.setattr(nld, "_make_client", lambda: FakeLive(data))
    out = nld.collect_live("A", [{"name": "ok"}, {"name": "dead"}])
    rep = _report(out)
    assert [u["device"] for u in rep["unknown_devices"]] == ["dead"]
    assert "No tunnel 80" in rep["unknown_devices"][0]["reason"]
    assert rep["checked"] == 1
    assert out.as_of  # live results are stamped "now"


def test_live_skips_offline_devices(monkeypatch):
    client = FakeLive({"up": ([], [])})
    monkeypatch.setattr(nld, "_make_client", lambda: client)
    out = nld.collect_live(
        "A", [{"name": "up", "conn_status": 1}, {"name": "down", "conn_status": 2}]
    )
    assert {c[1] for c in client.calls} == {"up"}
    assert [r["offline"] for r in out.results] == [False, True]


def test_cache_enabled_needs_both_flags(monkeypatch):
    assert nld.cache_enabled() is True
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", False)
    assert nld.cache_enabled() is False
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", True)
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", False)
    assert nld.cache_enabled() is False


# ── prefilter ─────────────────────────────────────────────────────────────────


def _tr(prefix, **extra):
    return route_store.trim_route(_route(prefix, **extra))


def test_relevant_routes_keeps_only_what_can_matter():
    q = network_lookup.parse_network("10.20.30.0/24")[0]
    keep = [
        _tr("10.20.30.0/24"),  # equal
        _tr("10.20.0.0/16"),  # broader
        _tr("10.0.0.0/8"),  # broader
        _tr("10.20.30.128/25"),  # inside
        _tr("10.20.30.9/32"),  # inside (host route is counted by the engine)
        _tr("0.0.0.0/0"),  # default route is counted by the engine
        _route("weird"),  # no stored prefix: left to the engine
    ]
    drop = [_tr("10.21.0.0/16"), _tr("192.168.0.0/16"), _tr("10.20.31.0/24")]
    assert nld.relevant_routes(keep + drop, q) == keep


@pytest.mark.parametrize(
    "query",
    ["10.20.30.0/24", "10.20.0.0/16", "10.0.0.0/8", "10.20.30.7/32", "172.16.0.0/12"],
)
def test_prefiltered_report_is_identical_to_unfiltered(query):
    import random

    rng = random.Random(7)
    devices = []
    for i in range(30):
        name = f"fw{i}"
        devices.append({"name": name})
        routes = [_tr("0.0.0.0/0", type="static")] if i % 3 == 0 else []
        for _ in range(200):
            plen = rng.choice([8, 12, 16, 20, 24, 24, 24, 28, 32])
            base = rng.choice([10, 10, 10, 172, 192]) << 24 | rng.getrandbits(24)
            base &= ~((1 << (32 - plen)) - 1) & 0xFFFFFFFF
            ip = ".".join(str((base >> s) & 255) for s in (24, 16, 8, 0))
            routes.append(
                _tr(
                    f"{ip}/{plen}",
                    type=rng.choice(["static", "bgp", "connect"]),
                    interface=rng.choice(["port1", "port2", "null"]),
                )
            )
        # make some of them match the query exactly / sit inside / contain it
        qnet = network_lookup.parse_network(query)[0]
        if i % 2 == 0:
            routes.append(_tr(str(qnet)))
        if i % 5 == 0:
            routes.append(
                _tr(str(qnet.supernet(prefixlen_diff=min(4, qnet.prefixlen))))
            )
        _store("A", name, [_iface(f"p{i}", f"10.{i}.0.1 255.255.0.0")], routes)
    q = network_lookup.parse_network(query)[0]
    full = network_lookup.build_report(q, *_unpack(nld.collect_cached("A", devices)))
    cut = network_lookup.build_report(q, *_unpack(nld.collect_cached("A", devices, q)))
    assert full["results"], (
        "fixture must produce matches or the comparison proves nothing"
    )
    assert cut == full


def _unpack(collected):
    return collected.results, collected.warnings
