"""Network Diagram live mode: apply_live and tunnel_states (pure, no FMG)."""

from app import network_diagram as nd

M29 = "255.255.255.248"
M30 = "255.255.255.252"


def _i(name, ip=None, mask="255.255.255.0", **kw):
    d = {"name": name, "type": "physical", "vdom": ["root"], "status": "up"}
    if ip:
        d["ip"] = [ip, mask]
    d.update(kw)
    return d


def _fw(name, interfaces, ipsec=None):
    return {
        "name": name,
        "model": "FortiGate-60F",
        "version": "v7.4.8",
        "vdoms": ["root"],
        "mgmt_vdom": "root",
        "interfaces": interfaces,
        "ipsec": ipsec or [],
        "sdwan": [],
    }


def _pills(graph, fw):
    f = next(x for x in graph["firewalls"] if x["id"] == fw)
    out = {}
    for v in f["vdoms"]:
        for p in v["interfaces"]:
            out[p["name"]] = p
            for c in p["children"]:
                out[c["name"]] = c
    return out


def _up(name, up=True):
    return {"name": name, "proxyid": [{"status": "up" if up else "down"}]}


# ── tunnel_states ─────────────────────────────────────────────────────────────


def test_tunnel_states_counts_dialup_children_and_any_up_selector():
    rows = [
        _up("hq"),
        _up("partner", up=False),
        {"name": "multi", "proxyid": [{"status": "down"}, {"status": "up"}]},
        {"name": "dial_0", "parent": "dial", "proxyid": [{"status": "up"}]},
        {"name": "dial_1", "parent": "dial", "proxyid": [{"status": "up"}]},
        {"name": "dial_2", "parent": "dial", "proxyid": [{"status": "down"}]},
        "junk",
        {"proxyid": []},
    ]
    states, children = nd.tunnel_states(rows)
    assert states == {"hq": "up", "partner": "down", "multi": "up"}
    assert children == {"dial": 2}


def test_tunnel_states_of_nothing():
    assert nd.tunnel_states(None) == ({}, {})


# ── apply_live: ports ─────────────────────────────────────────────────────────


def test_pills_take_link_state_admin_down_and_inherit_down_the_tree():
    a = _fw(
        "A",
        [
            _i("wan1", "203.0.113.2", M29, role="wan"),
            _i("port6", status="down"),
            _i("lan", "10.1.0.1", type="aggregate", member=["port1", "port2"]),
            _i("port1"),
            _i("port2"),
            _i("v10", "10.1.10.1", type="vlan", interface="lan", vlanid=10),
            _i("v20", "10.1.20.1", type="vlan", interface="lan", vlanid=20),
            _i("loop0", "10.255.0.1", "255.255.255.255", type="loopback"),
            _i("dmz", "192.168.50.1"),
        ],
    )
    g = nd.build_graph("X", [a])
    nd.apply_live(
        g,
        {
            "A": {
                "state": "ok",
                "links": {
                    "wan1": {"link": True},
                    "port6": {"link": False},
                    "port1": {"link": False},
                    "port2": {"link": True},
                    "v20": {"link": False},
                },
                "tunnels": [],
            }
        },
    )
    pills = _pills(g, "A")
    assert g["mode"] == "live"
    assert pills["wan1"]["live"] == "up"
    assert pills["port6"]["live"] == "admin-down"  # config wins over link
    assert pills["lan"]["live"] == "up"  # aggregate: any member up
    assert pills["v10"]["live"] == "up"  # VLAN not reported: follows its parent
    assert pills["v20"]["live"] == "down"  # reported: its own state
    assert pills["loop0"]["live"] == "up"
    assert pills["dmz"]["live"] is None  # not reported, nothing to infer from
    assert g["firewalls"][0]["live"] == {"state": "ok"}


def test_vlan_under_an_admin_down_parent_is_down():
    a = _fw(
        "A",
        [
            _i("port3", status="down"),
            _i("v30", "10.3.30.1", type="vlan", interface="port3", vlanid=30),
        ],
    )
    g = nd.apply_live(nd.build_graph("X", [a]), {"A": {"state": "ok", "links": {}}})
    assert _pills(g, "A")["v30"]["live"] == "down"


# ── apply_live: links and stubs ───────────────────────────────────────────────


def _pair():
    a = _fw(
        "A",
        [_i("wan1", "203.0.113.2", M29, role="wan"), _i("port5", "192.0.2.1", M30)],
        ipsec=[
            {"name": "to-b", "interface": ["wan1"], "remote-gw": "198.51.100.10"},
            {"name": "partner", "interface": ["wan1"], "remote-gw": "203.0.113.200"},
            {
                "name": "dial",
                "interface": ["wan1"],
                "type": "dynamic",
                "remote-gw": "0.0.0.0",
            },
        ],
    )
    b = _fw(
        "B",
        [_i("wan1", "198.51.100.10", M29, role="wan"), _i("port1", "192.0.2.2", M30)],
        ipsec=[{"name": "to-a", "interface": ["wan1"], "remote-gw": "203.0.113.2"}],
    )
    return nd.build_graph("X", [a, b])


def _by_kind(g):
    return {link["kind"]: link for link in g["links"]}


def test_links_and_tunnels_take_live_state():
    g = _pair()
    nd.apply_live(
        g,
        {
            "A": {
                "state": "ok",
                "links": {"wan1": {"link": True}, "port5": {"link": True}},
                "tunnels": [
                    _up("to-b", up=False),
                    _up("partner", up=False),
                    {"name": "dial_0", "parent": "dial", "proxyid": [{"status": "up"}]},
                ],
            },
            "B": {
                "state": "ok",
                "links": {"wan1": {"link": True}, "port1": {"link": False}},
                "tunnels": [_up("to-a")],
            },
        },
    )
    links = _by_kind(g)
    assert links["subnet"]["status"] == "down"  # one end down
    assert links["ipsec"]["status"] == "up"  # B sees to-a up: up wins
    stubs = {s["name"]: s for s in g["stubs"]}
    assert stubs["partner"]["status"] == "down"
    assert (stubs["dial"]["status"], stubs["dial"]["clients"]) == ("up", 1)


def test_both_ends_up_is_up_and_idle_dialup():
    g = _pair()
    up = {"wan1": {"link": True}, "port5": {"link": True}, "port1": {"link": True}}
    nd.apply_live(
        g,
        {
            "A": {"state": "ok", "links": up, "tunnels": [_up("to-b", up=False)]},
            "B": {"state": "ok", "links": up, "tunnels": [_up("to-a", up=False)]},
        },
    )
    links = _by_kind(g)
    assert links["subnet"]["status"] == "up"
    assert links["ipsec"]["status"] == "down"
    stubs = {s["name"]: s for s in g["stubs"]}
    assert (stubs["dial"]["status"], stubs["dial"]["clients"]) == ("idle", 0)
    assert stubs["partner"]["status"] is None  # not in the monitor answer


def test_offline_or_missing_firewall_stays_in_config_view():
    g = _pair()
    nd.apply_live(g, {"A": {"state": "offline"}})
    states = {f["id"]: f["live"]["state"] for f in g["firewalls"]}
    assert states == {"A": "offline", "B": "unreachable"}
    assert all(p["live"] is None for p in _pills(g, "A").values())
    assert all(link["status"] is None for link in g["links"])
    assert all(s["status"] is None for s in g["stubs"])


def test_partial_keeps_ports_but_not_tunnels():
    g = _pair()
    nd.apply_live(
        g,
        {
            "A": {
                "state": "partial",
                "links": {"port5": {"link": True}},
                "tunnels": None,
            },
            "B": {"state": "ok", "links": {"port1": {"link": True}}, "tunnels": []},
        },
    )
    assert _by_kind(g)["subnet"]["status"] == "up"
    assert _by_kind(g)["ipsec"]["status"] is None
    assert all(s["status"] is None for s in g["stubs"])


def test_unknown_state_is_treated_as_unreachable():
    g = _pair()
    nd.apply_live(g, {"A": {"state": "weird", "links": {"port5": {"link": True}}}})
    assert g["firewalls"][0]["live"]["state"] == "unreachable"
    assert _pills(g, "A")["port5"]["live"] is None
