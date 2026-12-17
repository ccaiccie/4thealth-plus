"""Network Diagram engine: normalizing interface config and building the stem."""

import pytest

from app import network_diagram as nd


def _fw(name, interfaces, **kw):
    rec = {
        "name": name,
        "model": "FortiGate-60F",
        "version": "v7.4.8",
        "vdoms": ["root"],
        "mgmt_vdom": "root",
        "interfaces": interfaces,
        "ipsec": [],
        "sdwan": [],
    }
    rec.update(kw)
    return rec


def _iface(name, ip=None, **kw):
    d = {"name": name, "type": "physical", "vdom": ["root"], "status": "up"}
    if ip:
        d["ip"] = ip
    d.update(kw)
    return d


def _pills(graph, fw=None):
    fw = (
        graph["firewalls"][0]
        if fw is None
        else next(f for f in graph["firewalls"] if f["id"] == fw)
    )
    return {p["name"]: p for v in fw["vdoms"] for p in v["interfaces"]}


# ── parse_ipv4 ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "raw, expected",
    [
        (["10.1.1.1", "255.255.255.0"], "10.1.1.1/24"),
        ("10.1.1.1 255.255.255.252", "10.1.1.1/30"),
        ("10.1.1.1/31", "10.1.1.1/31"),
        ("10.1.1.1 /29", "10.1.1.1/29"),
        ("10.9.9.9", "10.9.9.9/32"),
    ],
)
def test_parse_ipv4_accepts_fmg_and_fortios_forms(raw, expected):
    assert nd.parse_ipv4(raw).with_prefixlen == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        [],
        ["0.0.0.0", "0.0.0.0"],
        "0.0.0.0 0.0.0.0",
        "nonsense",
        42,
        ["1.2.3.4", "x"],
    ],
)
def test_parse_ipv4_rejects_empty_and_garbage(raw):
    assert nd.parse_ipv4(raw) is None


# ── normalize_interface ───────────────────────────────────────────────────────


def test_normalize_fmg_device_db_shape():
    raw = {
        "name": "vlan110",
        "type": "vlan",
        "vdom": ["root"],
        "interface": ["lan-agg"],
        "vlanid": 110,
        "ip": ["10.10.110.1", "255.255.255.0"],
        "secondaryip": [{"id": 1, "ip": ["10.10.111.1", "255.255.255.0"]}],
        "status": "up",
        "role": "lan",
        "alias": "users",
        "allowaccess": ["ping", "https"],
        "ipv6": {"ip6-address": "2001:db8::1/64"},
    }
    out = nd.normalize_interface(raw)
    assert out["ip"] == "10.10.110.1/24"
    assert out["network"] == "10.10.110.0/24"
    assert out["secondary"] == [{"ip": "10.10.111.1/24", "network": "10.10.111.0/24"}]
    assert out["parent"] == "lan-agg"
    assert out["vlan_id"] == 110
    assert out["allowaccess"] == ["ping", "https"]
    assert out["v6"] is True
    assert out["vdom"] == "root"


def test_normalize_fortios_rest_shape():
    raw = {
        "name": "lan",
        "type": "aggregate",
        "vdom": "dmz",
        "ip": "192.168.1.1 255.255.255.0",
        "member": [{"interface-name": "port1"}, {"interface-name": "port2"}],
        "allowaccess": "ping ssh",
        "status": "down",
        "ipv6": {"ip6-address": "::/0"},
    }
    out = nd.normalize_interface(raw)
    assert out["members"] == ["port1", "port2"]
    assert out["allowaccess"] == ["ping", "ssh"]
    assert out["status"] == "down"
    assert out["vdom"] == "dmz"
    assert out["v6"] is False


def test_normalize_handles_int_enums_and_missing_fields():
    out = nd.normalize_interface({"name": "x", "type": 7, "status": 0}, "vd1")
    assert out["type"] == "other"
    assert out["status"] == "down"
    assert out["vdom"] == "vd1"
    assert out["ip"] is None and out["secondary"] == []
    assert nd.normalize_interface({"type": "physical"}) is None
    assert nd.normalize_interface("port1") is None


def test_members_only_kept_for_group_types():
    out = nd.normalize_interface({"name": "p", "type": "physical", "member": ["a"]})
    assert out["members"] == []


def test_normalize_phase1():
    t = nd.normalize_phase1(
        {
            "name": "hq",
            "interface": ["wan1"],
            "remote-gw": "198.51.100.1",
            "type": "static",
        }
    )
    assert t == {
        "name": "hq",
        "vdom": "root",
        "interface": "wan1",
        "remote_gw": "198.51.100.1",
        "dialup": False,
    }
    d = nd.normalize_phase1({"name": "dial", "type": "dynamic", "remote-gw": "0.0.0.0"})
    assert d["dialup"] is True and d["remote_gw"] is None
    ddns = nd.normalize_phase1(
        {"name": "x", "remote-gw": "0.0.0.0", "remotegw-ddns": "vpn.example.net"}
    )
    assert ddns["remote_gw"] == "vpn.example.net"


def test_ha_mode():
    assert nd.ha_mode({"ha_mode": 1}) == "a-p"
    assert nd.ha_mode({"ha_mode": "a-a"}) == "a-a"
    assert nd.ha_mode({"ha_mode": 0}) is None
    assert nd.ha_mode({}) is None


# ── Stem ──────────────────────────────────────────────────────────────────────


def test_vlans_hang_under_parent_and_members_are_folded():
    fw = _fw(
        "FW1",
        [
            _iface("port1"),
            _iface("port2"),
            _iface(
                "agg",
                ["10.0.0.1", "255.255.255.0"],
                type="aggregate",
                member=["port1", "port2"],
            ),
            _iface(
                "v10",
                ["10.0.10.1", "255.255.255.0"],
                type="vlan",
                interface=["agg"],
                vlanid=10,
            ),
            _iface("v20", None, type="vlan", interface=["agg"], vlanid=20),
        ],
    )
    g = nd.build_graph("A", [fw])
    pills = _pills(g)
    assert set(pills) == {"agg"}
    assert [c["name"] for c in pills["agg"]["children"]] == ["v10", "v20"]
    assert pills["agg"]["members"] == ["port1", "port2"]
    assert pills["agg"]["children"][1]["addressed"] is False


def test_vlan_in_other_vdom_than_parent_stays_top_level():
    fw = _fw(
        "FW1",
        [
            _iface("port1", ["10.0.0.1", "255.255.255.0"]),
            _iface(
                "v10",
                ["10.0.10.1", "255.255.255.0"],
                type="vlan",
                interface=["port1"],
                vdom=["vd1"],
            ),
        ],
        vdoms=["root", "vd1"],
    )
    g = nd.build_graph("A", [fw])
    bands = {
        v["name"]: [p["name"] for p in v["interfaces"]]
        for v in g["firewalls"][0]["vdoms"]
    }
    assert bands == {"root": ["port1"], "vd1": ["v10"]}


def test_order_wan_first_loopback_last_and_tunnels_hidden():
    fw = _fw(
        "FW1",
        [
            _iface("lo0", ["10.255.0.1", "255.255.255.255"], type="loopback"),
            _iface("port3", ["10.3.0.1", "255.255.255.0"]),
            _iface("port10", ["10.10.0.1", "255.255.255.0"]),
            _iface("wan1", ["203.0.113.2", "255.255.255.248"], role="wan"),
            _iface("hq", type="tunnel", interface=["wan1"]),
            _iface("gre1", type="tunnel"),
        ],
        ipsec=[{"name": "hq", "interface": ["wan1"], "remote-gw": "198.51.100.1"}],
    )
    g = nd.build_graph("A", [fw])
    names = [p["name"] for p in g["firewalls"][0]["vdoms"][0]["interfaces"]]
    assert names == ["wan1", "gre1", "port3", "port10", "lo0"]


def test_unaddressed_flags_and_counts():
    fw = _fw(
        "FW1",
        [
            _iface("port1", ["10.0.0.1", "255.255.255.0"]),
            _iface("port2"),
            _iface("port3", secondaryip=[{"ip": ["10.3.0.1", "255.255.255.0"]}]),
        ],
    )
    g = nd.build_graph("A", [fw])
    pills = _pills(g)
    assert pills["port1"]["addressed"] and not pills["port2"]["addressed"]
    assert pills["port3"]["addressed"]
    assert g["firewalls"][0]["counts"]["addressed"] == 2
    assert g["firewalls"][0]["counts"]["interfaces"] == 3


def test_collapse_vlans_over_threshold():
    vlans = [
        _iface(
            f"v{i}",
            [f"10.1.{i}.1", "255.255.255.0"],
            type="vlan",
            interface=["port1"],
            vlanid=i,
        )
        for i in range(nd.COLLAPSE_VLANS_OVER + 1)
    ]
    g = nd.build_graph("A", [_fw("FW1", [_iface("port1"), *vlans])])
    assert g["firewalls"][0]["collapse_vlans"] is True
    small = nd.build_graph("A", [_fw("FW1", [_iface("port1"), *vlans[:3]])])
    assert small["firewalls"][0]["collapse_vlans"] is False


def test_duplicate_interface_names_are_dropped():
    fw = _fw("FW1", [_iface("port1", ["10.0.0.1", "255.255.255.0"]), _iface("port1")])
    g = nd.build_graph("A", [fw])
    assert g["firewalls"][0]["counts"]["interfaces"] == 1


def test_sdwan_zone_is_attached_to_member_pill():
    fw = _fw(
        "FW1",
        [_iface("wan1", ["192.0.2.66", "255.255.255.224"], role="wan")],
        sdwan=[{"interface": "wan1", "zone": "virtual-wan-link"}],
    )
    assert _pills(nd.build_graph("A", [fw]))["wan1"]["zone"] == "virtual-wan-link"


def test_graph_shape():
    g = nd.build_graph("Ent-1", [_fw("FW1", [])], generated="2026-12-17T00:00:00+00:00")
    assert set(g) == {
        "adom",
        "mode",
        "generated",
        "firewalls",
        "links",
        "stubs",
        "clouds",
        "warnings",
    }
    assert g["mode"] == "config" and g["adom"] == "Ent-1"
    fw = g["firewalls"][0]
    assert fw["selected"] is True and fw["peer"] is False
    assert fw["vdoms"] == [{"name": "root", "interfaces": [], "mgmt": False}]
