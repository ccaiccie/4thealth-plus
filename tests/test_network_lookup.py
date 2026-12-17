"""Tests for the pure Network Lookup classification module."""

import ipaddress

import pytest

from app import network_lookup as nl

N = ipaddress.ip_network


def _iface(name="port1", ip="10.20.30.1 255.255.255.0", vdom="root", **kw):
    d = {"name": name, "ip": ip, "vdom": vdom, "status": "up", "secondaryip": []}
    d.update(kw)
    return d


def _route(prefix, rtype="static", iface="port1", gw="10.0.0.1", vdom="root", **kw):
    d = {
        "ip_mask": prefix,
        "type": rtype,
        "interface": iface,
        "gateway": gw,
        "distance": 10,
        "vdom": vdom,
    }
    d.update(kw)
    return d


def _dev(name, interfaces=(), routes=(), **kw):
    d = {
        "device": name,
        "interfaces": None if interfaces is None else list(interfaces),
        "routes": None if routes is None else list(routes),
        "error": None,
        "offline": False,
        "ha": False,
    }
    d.update(kw)
    return d


# ── parse_network ─────────────────────────────────────────────────────────────


def test_parse_network_normalises_host_bits():
    net, warnings = nl.parse_network("10.1.2.5/24")
    assert net == N("10.1.2.0/24")
    assert len(warnings) == 1 and "10.1.2.0/24" in warnings[0]


def test_parse_network_clean_has_no_warning():
    net, warnings = nl.parse_network("10.1.2.0/24")
    assert net == N("10.1.2.0/24") and warnings == []


def test_parse_network_bare_ip_is_slash32():
    net, _ = nl.parse_network("10.1.2.3")
    assert net == N("10.1.2.3/32")


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "2001:db8::/32", "abc", "", None, 5])
def test_parse_network_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        nl.parse_network(bad)


# ── parse helpers ─────────────────────────────────────────────────────────────


def test_parse_iface_ip_variants():
    assert nl.parse_iface_ip("10.1.2.1 255.255.255.0") == N("10.1.2.0/24")
    assert nl.parse_iface_ip("0.0.0.0 0.0.0.0") is None
    assert nl.parse_iface_ip("") is None
    assert nl.parse_iface_ip("garbage") is None


def test_parse_route_prefix_variants():
    assert nl.parse_route_prefix({"ip_mask": "10.0.0.0/8"}) == N("10.0.0.0/8")
    assert nl.parse_route_prefix({"network": "10.0.0.0 255.0.0.0"}) == N("10.0.0.0/8")
    assert nl.parse_route_prefix({"prefix": "10.1.0.0/16"}) == N("10.1.0.0/16")
    assert nl.parse_route_prefix({}) is None


# ── classify_device ───────────────────────────────────────────────────────────

Q = N("10.20.30.0/24")


def _kinds(res):
    return [r["kind"] for r in res["rows"]]


def test_attached_on_primary_interface():
    res = nl.classify_device("FW-A", [_iface()], [], Q)
    assert _kinds(res) == ["attached"]
    assert res["rows"][0]["source"] == "interface"


def test_attached_on_secondary_ip():
    iface = _iface(
        ip="192.168.1.1 255.255.255.0",
        secondaryip=[{"ip": "10.20.30.1 255.255.255.0"}],
    )
    res = nl.classify_device("FW-A", [iface], [], Q)
    assert _kinds(res) == ["attached"]
    assert res["rows"][0]["source"] == "secondary"


def test_connected_route_merges_into_interface_row():
    routes = [_route("10.20.30.0/24", rtype="connect", gw="0.0.0.0")]
    res = nl.classify_device("FW-A", [_iface()], routes, Q)
    assert _kinds(res) == ["attached"]


def test_exact_static_route_is_routed():
    res = nl.classify_device("FW-A", [], [_route("10.20.30.0/24", gw="10.0.0.1")], Q)
    assert _kinds(res) == ["routed"]
    row = res["rows"][0]
    assert row["gateway"] == "10.0.0.1" and row["interface"] == "port1"
    assert row["distance"] == 10


def test_broader_route_and_interface():
    res = nl.classify_device("FW-A", [], [_route("10.0.0.0/8")], Q)
    assert _kinds(res) == ["broader"]
    res = nl.classify_device("FW-A", [_iface(ip="10.20.0.1 255.255.0.0")], [], Q)
    assert _kinds(res) == ["broader"]


def test_default_route_never_a_row():
    res = nl.classify_device("FW-A", [], [_route("0.0.0.0/0")], Q)
    assert res["rows"] == []
    assert res["default_route_only"] is True


def test_blackhole_route_not_reachability():
    routes = [_route("10.20.30.0/24", iface="Null"), _route("10.0.0.0/8", iface="Null")]
    res = nl.classify_device("FW-A", [], routes, Q)
    assert not [r for r in res["rows"] if r["kind"] in ("routed", "broader")]


def test_more_specific_excludes_host_routes():
    q = N("10.0.0.0/16")
    routes = [_route("10.0.1.0/24"), _route("10.0.0.5/32")]
    res = nl.classify_device("FW-A", [], routes, q)
    assert _kinds(res) == ["more_specific"]
    assert res["excluded_host_routes"] == 1


def test_more_specific_host_routes_kept_for_slash32_query():
    res = nl.classify_device("FW-A", [], [_route("10.0.0.5/32")], N("10.0.0.5/32"))
    assert _kinds(res) == ["routed"]
    assert res["excluded_host_routes"] == 0


def test_down_interface_tagged():
    res = nl.classify_device("FW-A", [_iface(status="down")], [], Q)
    assert res["rows"][0]["status"] == "down"


# ── build_report ──────────────────────────────────────────────────────────────


def test_build_report_caps_more_specific_per_device():
    q = N("10.0.0.0/16")
    routes = [_route(f"10.0.{i}.0/24") for i in range(1, 13)]
    rep = nl.build_report(q, [_dev("FW-A", routes=routes)], [])
    ms = [r for r in rep["results"] if r["kind"] == "more_specific"]
    assert len(ms) == nl.MAX_PER_DEVICE
    assert rep["more_specific_counts"]["hidden"] == 12 - nl.MAX_PER_DEVICE


def test_build_report_caps_more_specific_total_and_keeps_exact():
    q = N("10.0.0.0/8")
    devs = [
        _dev(
            f"FW-{i:03d}",
            routes=[_route(f"10.{i}.{j}.0/24") for j in range(5)],
        )
        for i in range(80)
    ]
    devs.append(_dev("FW-OWNER", interfaces=[_iface(ip="10.0.0.1 255.0.0.0")]))
    devs.append(_dev("FW-ROUTED", routes=[_route("10.0.0.0/8")]))
    rep = nl.build_report(q, devs, [])
    ms = [r for r in rep["results"] if r["kind"] == "more_specific"]
    assert len(ms) <= nl.MAX_MORE_SPECIFIC_TOTAL
    assert rep["more_specific_counts"]["shown"] == len(ms)
    assert rep["more_specific_counts"]["hidden"] == 400 - len(ms)
    kinds = {r["kind"] for r in rep["results"]}
    assert {"attached", "routed"} <= kinds


def test_build_report_unknown_never_no_match():
    devs = [
        _dev("FW-A", interfaces=[_iface()]),
        _dev("FW-B", interfaces=None, routes=None, error="boom"),
        _dev("FW-C", interfaces=None, routes=None, offline=True),
    ]
    rep = nl.build_report(Q, devs, [])
    assert rep["total_devices"] == 3
    assert rep["checked"] == 1
    assert {u["device"] for u in rep["unknown_devices"]} == {"FW-B", "FW-C"}
    assert "checked 1 of 3" in rep["summary"]


def test_build_report_partial_device():
    devs = [_dev("FW-A", interfaces=[_iface()], routes=None, error="routes failed")]
    rep = nl.build_report(Q, devs, [])
    assert "FW-A" in [p["device"] for p in rep["partial_devices"]]
    assert [r["kind"] for r in rep["results"]] == ["attached"]
    assert rep["unknown_devices"] == []


def test_summary_leads_with_owner():
    devs = [
        _dev("FW-A", interfaces=[_iface()]),
        _dev("FW-B", routes=[_route("10.20.30.0/24")]),
    ]
    rep = nl.build_report(Q, devs, [])
    assert rep["owner_devices"] == ["FW-A"]
    assert rep["summary"].startswith("Directly attached on FW-A")
    assert "behind" not in rep["summary"].lower()


def test_summary_no_owner_names_longest_prefix_holders():
    devs = [
        _dev("FW-A", routes=[_route("10.20.0.0/16")]),
        _dev("FW-B", routes=[_route("10.0.0.0/8")]),
    ]
    rep = nl.build_report(Q, devs, [])
    assert rep["owner_devices"] == []
    assert "No firewall in this ADOM has this network on an interface" in rep["summary"]
    assert "FW-A" in rep["summary"]
    assert "behind" not in rep["summary"].lower()


def test_build_report_counts_default_route_only():
    devs = [_dev("FW-A", routes=[_route("0.0.0.0/0")]), _dev("FW-B")]
    rep = nl.build_report(Q, devs, [])
    assert rep["default_route_only_count"] == 1
    assert rep["results"] == []


def test_build_report_passes_warnings_and_query():
    rep = nl.build_report(Q, [], ["note"])
    assert rep["warnings"] == ["note"] and rep["query"] == "10.20.30.0/24"


# ── review fixes ──────────────────────────────────────────────────────────────


def test_all_devices_failed_summary_makes_no_negative_claim():
    devs = [_dev(f"FW-{i}", interfaces=None, routes=None, error="x") for i in range(3)]
    rep = nl.build_report(Q, devs, [])
    assert rep["checked"] == 0
    assert "No firewall in this ADOM has this network" not in rep["summary"]
    assert "could be checked" in rep["summary"]


def test_nothing_found_but_some_unknown_is_worded_as_checked_only():
    devs = [_dev("FW-A"), _dev("FW-B", interfaces=None, routes=None, error="x")]
    rep = nl.build_report(Q, devs, [])
    assert rep["summary"].startswith("None of the 1 firewall")
    assert "in this ADOM" not in rep["summary"].split("—")[0]


def test_partial_device_not_counted_as_checked_and_rows_marked():
    devs = [
        _dev("FW-A", interfaces=[_iface()], routes=None, error="routes failed"),
        _dev("FW-B"),
    ]
    rep = nl.build_report(Q, devs, [])
    assert rep["checked"] == 1 and rep["total_devices"] == 2
    assert "partial" in rep["results"][0]["note"].lower()
    assert "checked 1 of 2" in rep["summary"]


def test_more_specific_interface_and_connected_route_shown_once():
    res = nl.classify_device(
        "fw1",
        [_iface("p1", "10.1.1.1 255.255.255.0")],
        [_route("10.1.1.0/24", rtype="connect", iface="p1", gw="0.0.0.0")],
        N("10.1.0.0/16"),
    )
    inside = [r for r in res["rows"] if r["kind"] == "more_specific"]
    assert [(r["prefix"], r["source"]) for r in inside] == [("10.1.1.0/24", "interface")]


def test_summary_mentions_more_specific_when_no_exact_match():
    rep = nl.build_report(
        N("10.1.0.0/16"), [_dev("fw1", [_iface("p1", "10.1.1.1 255.255.255.0")])], []
    )
    assert "No firewall in this ADOM has this exact network" in rep["summary"]
    assert "more specific networks inside it" in rep["summary"]
