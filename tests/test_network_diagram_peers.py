"""Network Diagram engine: links, stubs, one-hop peers, clouds, HA and VDOMs."""

from app import network_diagram as nd

M24 = "255.255.255.0"
M30 = "255.255.255.252"
M29 = "255.255.255.248"


def _fw(name, interfaces, ipsec=None, **kw):
    rec = {
        "name": name,
        "vdoms": ["root"],
        "mgmt_vdom": "root",
        "interfaces": interfaces,
        "ipsec": ipsec or [],
        "sdwan": [],
    }
    rec.update(kw)
    return rec


def _i(name, ip, mask, **kw):
    d = {
        "name": name,
        "type": "physical",
        "vdom": ["root"],
        "status": "up",
        "ip": [ip, mask],
    }
    d.update(kw)
    return d


def _ends(link):
    return sorted((e["fw"], e["iface"]) for e in link["ends"])


def test_p2p_subnet_links_two_firewalls():
    a = _fw("A", [_i("port5", "192.0.2.1", M30)])
    b = _fw("B", [_i("port1", "192.0.2.2", M30)])
    g = nd.build_graph("X", [a, b])
    assert len(g["links"]) == 1
    link = g["links"][0]
    assert link["kind"] == "subnet" and link["network"] == "192.0.2.0/30"
    assert _ends(link) == [("A", "port5"), ("B", "port1")]
    assert link["id"] == "L1"
    assert g["clouds"] == []


def test_slash31_links():
    a = _fw("A", [_i("p", "10.9.9.0", "255.255.255.254")])
    b = _fw("B", [_i("p", "10.9.9.1", "255.255.255.254")])
    assert len(nd.build_graph("X", [a, b])["links"]) == 1


def test_lan_sized_shared_subnet_warns_instead_of_linking():
    a = _fw("A", [_i("lan", "10.0.0.1", M24, role="lan")])
    b = _fw("B", [_i("lan", "10.0.0.2", M24, role="lan")])
    g = nd.build_graph("X", [a, b])
    assert g["links"] == []
    assert any("share the subnet 10.0.0.0/24" in w for w in g["warnings"])
    assert g["clouds"] == [{"between": ["A", "B"], "label": "No shared link found"}]


def test_shared_wan_subnet_links_when_every_end_is_wan():
    a = _fw("A", [_i("wan1", "203.0.113.2", M29, role="wan")])
    b = _fw("B", [_i("wan1", "203.0.113.3", M29, role="wan")])
    assert len(nd.build_graph("X", [a, b])["links"]) == 1
    c = _fw("C", [_i("lan", "203.0.113.4", M29, role="lan")])
    g = nd.build_graph("X", [a, c])
    assert g["links"] == []


def test_same_address_is_not_a_link():
    a = _fw("A", [_i("p", "192.0.2.1", M30)])
    b = _fw("B", [_i("p", "192.0.2.1", M30)])
    g = nd.build_graph("X", [a, b])
    assert g["links"] == []
    assert any("same address" in w for w in g["warnings"])


def test_secondary_address_can_link():
    a = _fw("A", [_i("p", "10.0.0.1", M24, secondaryip=[{"ip": ["192.0.2.5", M30]}])])
    b = _fw("B", [_i("p", "192.0.2.6", M30)])
    g = nd.build_graph("X", [a, b])
    assert _ends(g["links"][0]) == [("A", "p"), ("B", "p")]


def test_ipsec_remote_gateway_matches_other_firewall():
    a = _fw(
        "A",
        [_i("wan1", "203.0.113.2", M29, role="wan")],
        ipsec=[{"name": "to-b", "interface": ["wan1"], "remote-gw": "198.51.100.10"}],
    )
    b = _fw(
        "B",
        [_i("wan1", "198.51.100.10", M29, role="wan")],
        ipsec=[{"name": "to-a", "interface": ["wan1"], "remote-gw": "203.0.113.2"}],
    )
    g = nd.build_graph("X", [a, b])
    ipsec = [link for link in g["links"] if link["kind"] == "ipsec"]
    assert len(ipsec) == 1  # both directions merge into one line
    assert ipsec[0]["name"] == "to-b / to-a"
    assert _ends(ipsec[0]) == [("A", "wan1"), ("B", "wan1")]
    assert g["stubs"] == []


def test_ipsec_to_unknown_gateway_is_a_stub():
    a = _fw(
        "A",
        [_i("wan1", "203.0.113.2", M29)],
        ipsec=[
            {"name": "partner", "interface": ["wan1"], "remote-gw": "203.0.113.200"},
            {
                "name": "dial",
                "interface": ["wan1"],
                "type": "dynamic",
                "remote-gw": "0.0.0.0",
            },
        ],
    )
    g = nd.build_graph("X", [a])
    assert g["links"] == []
    stubs = {s["name"]: s for s in g["stubs"]}
    assert (
        stubs["partner"]["label"] == "203.0.113.200" and not stubs["partner"]["dialup"]
    )
    assert stubs["dial"]["label"] == "dial-up" and stubs["dial"]["dialup"]


def test_peer_is_pulled_in_one_hop_with_linked_ports_only():
    a = _fw("A", [_i("port5", "192.0.2.1", M30)])
    peer = _fw(
        "P",
        [
            _i("port1", "192.0.2.2", M30),
            _i("lan", "10.20.0.1", M24),
            _i("port2", "192.0.2.9", M30),
        ],
    )
    far = _fw("Far", [_i("port1", "192.0.2.10", M30)])  # two hops from A
    g = nd.build_graph("X", [a], [peer, far])
    ids = [f["id"] for f in g["firewalls"]]
    assert ids == ["A", "P"]
    p = g["firewalls"][1]
    assert p["peer"] is True and p["selected"] is False
    assert [i["name"] for i in p["vdoms"][0]["interfaces"]] == ["port1"]
    # The peer-to-far link is not drawn: neither end was selected.
    assert all("Far" not in {e["fw"] for e in link["ends"]} for link in g["links"])


def test_ipsec_to_unselected_firewall_pulls_it_in_as_peer():
    a = _fw(
        "A",
        [_i("wan1", "203.0.113.2", M29)],
        ipsec=[{"name": "t", "interface": ["wan1"], "remote-gw": "198.51.100.10"}],
    )
    peer = _fw("P", [_i("wan1", "198.51.100.10", M29), _i("lan", "10.0.0.1", M24)])
    g = nd.build_graph("X", [a], [peer])
    assert [f["id"] for f in g["firewalls"]] == ["A", "P"]


def test_peers_are_placed_next_to_their_firewall():
    a = _fw("A", [_i("p", "192.0.2.1", M30)])
    b = _fw("B", [_i("p", "192.0.2.5", M30)])
    pa = _fw("PA", [_i("p", "192.0.2.2", M30)])
    pb = _fw("PB", [_i("p", "192.0.2.6", M30)])
    g = nd.build_graph("X", [b, a], [pa, pb])
    assert [f["id"] for f in g["firewalls"]] == ["B", "PB", "A", "PA"]


def test_cloud_joins_unlinked_groups_in_selection_order():
    a = _fw("A", [_i("p", "192.0.2.1", M30)])
    b = _fw("B", [_i("p", "192.0.2.2", M30)])
    c = _fw("C", [_i("p", "10.7.0.1", M24)])
    d = _fw("D", [_i("p", "10.8.0.1", M24)])
    g = nd.build_graph("X", [c, a, b, d])
    assert g["clouds"] == [
        {"between": ["C", "A"], "label": "No shared link found"},
        {"between": ["A", "D"], "label": "No shared link found"},
    ]


def test_link_through_a_peer_counts_as_connected():
    a = _fw("A", [_i("p", "192.0.2.1", M30)])
    b = _fw("B", [_i("p", "192.0.2.5", M30)])
    hub = _fw("H", [_i("x", "192.0.2.2", M30), _i("y", "192.0.2.6", M30)])
    g = nd.build_graph("X", [a, b], [hub])
    assert g["clouds"] == []


def test_single_firewall_has_no_cloud():
    assert nd.build_graph("X", [_fw("A", [])])["clouds"] == []


def test_ha_vdoms_mgmt_and_vdom_link():
    fw = _fw(
        "A",
        [
            _i("port1", "10.0.0.1", M24),
            _i("vl0", "10.254.0.1", M30, type="vdom-link"),
            _i("vl1", "10.254.0.2", M30, type="vdom-link", vdom=["ot"]),
            _i("port8", "172.16.0.1", M24, vdom=["ot"]),
        ],
        vdoms=["root", "ot"],
        ha={"mode": "a-p", "members": ["A-1", "A-2"]},
    )
    g = nd.build_graph("X", [fw])
    out = g["firewalls"][0]
    assert out["ha"] == {"mode": "a-p", "members": ["A-1", "A-2"]}
    assert [(v["name"], v["mgmt"]) for v in out["vdoms"]] == [
        ("root", True),
        ("ot", False),
    ]
    vlinks = [link for link in g["links"] if link["kind"] == "vdom-link"]
    assert len(vlinks) == 1 and _ends(vlinks[0]) == [("A", "vl0"), ("A", "vl1")]
    # Interfaces on one firewall never make a subnet link with each other.
    assert not [link for link in g["links"] if link["kind"] == "subnet"]


def test_out_of_sync_firewall_warns():
    g = nd.build_graph("X", [_fw("A", [], in_sync=False)])
    assert g["firewalls"][0]["in_sync"] is False
    assert any("out of sync" in w for w in g["warnings"])


def test_caller_warnings_are_kept():
    g = nd.build_graph("X", [_fw("A", [])], warnings=["first"])
    assert g["warnings"][0] == "first"
