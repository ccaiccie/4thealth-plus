"""Network Diagram data collection: device database first, proxy fallback, peers."""

import threading
from typing import ClassVar

import pytest

from app import network_diagram_data as ndd
from app.fmg_client import FMGError

M30 = ["192.0.2.1", "255.255.255.252"]


def _dev(name, **kw):
    d = {
        "name": name,
        "platform_str": "FortiGate-60F",
        "os_ver": 7,
        "mr": 4,
        "patch": 8,
        "conf_status": 1,
        "ha_mode": 0,
        "mgt_vdom": "root",
        "vdom": [{"name": "root"}],
    }
    d.update(kw)
    return d


class FakeClient:
    """One instance per thread, as make_client() gives; calls are shared."""

    calls: ClassVar[list] = []
    lock = threading.Lock()
    db_fail: ClassVar[set] = set()
    proxy_fail: ClassVar[set] = set()
    interfaces: ClassVar[dict] = {}
    ipsec: ClassVar[dict] = {}
    links: ClassVar[dict] = {}
    tunnels: ClassVar[dict] = {}
    live_fail: ClassVar[set] = set()
    ipsec_fail: ClassVar[set] = set()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def _log(self, *call):
        with self.lock:
            FakeClient.calls.append(call)

    def get_device_db_interfaces(self, device):
        self._log("db_if", device)
        if device in self.db_fail:
            raise FMGError("no", code=-3)
        return self.interfaces.get(device, [])

    def get_device_db_ipsec_phase1(self, device, vdom):
        self._log("db_ipsec", device, vdom)
        return self.ipsec.get(device, [])

    def get_device_db_sdwan_members(self, device, vdom):
        self._log("db_sdwan", device, vdom)
        raise FMGError("sdwan not configured")

    def get_device_interfaces_strict(self, adom, device):
        self._log("proxy_if", device)
        if device in self.proxy_fail:
            raise FMGError("unreachable")
        return [{"name": "port1", "vdom": "root", "ip": "192.0.2.2 255.255.255.252"}]

    def get_device_ipsec_phase1(self, adom, device):
        self._log("proxy_ipsec", device)
        return []

    def get_device_link_status(self, adom, device):
        self._log("live_if", device)
        if device in self.live_fail:
            raise FMGError("no tunnel")
        return self.links.get(device, {})

    def get_device_ipsec_status(self, adom, device):
        self._log("live_ipsec", device)
        if device in self.ipsec_fail:
            raise FMGError("denied", code=-11)
        return self.tunnels.get(device, [])


@pytest.fixture
def fake(monkeypatch):
    FakeClient.calls = []
    FakeClient.db_fail = set()
    FakeClient.proxy_fail = set()
    FakeClient.interfaces = {}
    FakeClient.ipsec = {}
    FakeClient.links = {}
    FakeClient.tunnels = {}
    FakeClient.live_fail = set()
    FakeClient.ipsec_fail = set()
    monkeypatch.setattr(ndd, "_make_client", FakeClient)
    return FakeClient


def test_reads_device_db_for_selected_and_interfaces_only_for_peers(fake):
    fake.interfaces = {
        "A": [{"name": "port5", "type": "physical", "vdom": ["root"], "ip": M30}],
        "B": [
            {
                "name": "port1",
                "type": "physical",
                "vdom": ["root"],
                "ip": ["192.0.2.2", "255.255.255.252"],
            }
        ],
    }
    g = ndd.collect_config("Ent-1", ["A"], [_dev("A"), _dev("B")])
    assert [f["id"] for f in g["firewalls"]] == ["A", "B"]
    assert g["firewalls"][1]["peer"] is True
    assert g["firewalls"][0]["version"] == "v7.4.8"
    assert g["firewalls"][0]["source"] == "fmg"
    kinds = {(c[0], c[1]) for c in fake.calls}
    assert ("db_ipsec", "A") in kinds and ("db_sdwan", "A") in kinds
    assert ("db_ipsec", "B") not in kinds and ("db_if", "B") in kinds
    assert not [c for c in fake.calls if c[0].startswith("proxy")]
    assert g["generated"]


def test_device_db_failure_falls_back_to_proxy_and_warns(fake):
    fake.db_fail = {"A"}
    g = ndd.collect_config("Ent-1", ["A"], [_dev("A")])
    fw = g["firewalls"][0]
    assert fw["source"] == "device"
    assert fw["counts"]["interfaces"] == 1
    assert any("read from the device" in w for w in g["warnings"])
    assert ("proxy_ipsec", "A") in fake.calls


def test_both_reads_failing_marks_the_firewall_unreadable(fake):
    fake.db_fail = {"A"}
    fake.proxy_fail = {"A"}
    g = ndd.collect_config("Ent-1", ["A"], [_dev("A")])
    assert g["firewalls"][0]["error"] == "unreadable"
    assert any("couldn't read its interfaces" in w for w in g["warnings"])


def test_unreadable_peer_candidates_stay_quiet(fake):
    fake.db_fail = {"B"}
    fake.proxy_fail = {"B"}
    g = ndd.collect_config("Ent-1", ["A"], [_dev("A"), _dev("B")])
    assert g["warnings"] == []


def test_unknown_selected_device_raises(fake):
    with pytest.raises(ndd.UnknownDevices) as exc:
        ndd.collect_config("Ent-1", ["A", "nope"], [_dev("A")])
    assert exc.value.names == ["nope"]
    assert fake.calls == []


def test_peer_scan_is_capped(fake, monkeypatch):
    monkeypatch.setattr(ndd, "PEER_SCAN_LIMIT", 2)
    devices = [_dev("A")] + [_dev(f"P{i}") for i in range(5)]
    g = ndd.collect_config("Ent-1", ["A"], devices)
    assert any("first 2 of the 5 other firewalls" in w for w in g["warnings"])
    read = {c[1] for c in fake.calls if c[0] == "db_if"}
    assert read == {"A", "P0", "P1"}


def test_duplicate_selection_is_read_once(fake):
    ndd.collect_config("Ent-1", ["A", "A"], [_dev("A")])
    assert [c for c in fake.calls if c[0] == "db_if"] == [("db_if", "A")]


def test_device_summary():
    s = ndd.device_summary(
        _dev("A", ha_mode=1, conf_status=2, vdom=[{"name": "root"}, {"name": "ot"}])
    )
    assert s == {
        "name": "A",
        "model": "FortiGate-60F",
        "version": "v7.4.8",
        "ha": "a-p",
        "vdoms": ["root", "ot"],
        "in_sync": False,
    }
    assert ndd.device_summary(_dev("B", conf_status=0))["in_sync"] is None


def test_ha_members_and_mgmt_vdom_reach_the_graph(fake):
    dev = _dev(
        "A",
        ha_mode=1,
        mgt_vdom=["ot"],
        vdom=[{"name": "root"}, {"name": "ot"}],
        ha_slave=[{"name": "A-1"}, {"name": "A-2"}],
    )
    g = ndd.collect_config("Ent-1", ["A"], [dev])
    fw = g["firewalls"][0]
    assert fw["ha"] == {"mode": "a-p", "members": ["A-1", "A-2"]}
    assert fw["mgmt_vdom"] == "ot"
    assert ("db_ipsec", "A", "ot") in fake.calls


# ── Live mode ─────────────────────────────────────────────────────────────────

B30 = ["192.0.2.2", "255.255.255.252"]


def _pair(fake):
    fake.interfaces = {
        "A": [{"name": "port5", "type": "physical", "vdom": ["root"], "ip": M30}],
        "B": [{"name": "port1", "type": "physical", "vdom": ["root"], "ip": B30}],
    }


def _pill(graph, fw, name):
    f = next(x for x in graph["firewalls"] if x["id"] == fw)
    return next(p for v in f["vdoms"] for p in v["interfaces"] if p["name"] == name)


def test_live_mode_reads_every_drawn_firewall_and_colors_the_link(fake):
    _pair(fake)
    fake.links = {"A": {"port5": {"link": True}}, "B": {"port1": {"link": False}}}
    g = ndd.collect_live("Ent-1", ["A"], [_dev("A", conn_status=1), _dev("B")])
    assert g["mode"] == "live"
    assert {c[1] for c in fake.calls if c[0] == "live_if"} == {"A", "B"}
    assert _pill(g, "A", "port5")["live"] == "up"
    assert _pill(g, "B", "port1")["live"] == "down"
    assert g["links"][0]["status"] == "down"
    assert [f["live"]["state"] for f in g["firewalls"]] == ["ok", "ok"]
    assert not g["warnings"]


def test_live_mode_skips_an_offline_firewall(fake):
    _pair(fake)
    fake.links = {"A": {"port5": {"link": True}}}
    g = ndd.collect_live(
        "Ent-1", ["A"], [_dev("A", conn_status=1), _dev("B", conn_status=2)]
    )
    assert ("live_if", "B") not in {c[:2] for c in fake.calls}
    b = next(f for f in g["firewalls"] if f["id"] == "B")
    assert b["live"]["state"] == "offline"
    assert _pill(g, "B", "port1")["live"] is None
    assert g["links"][0]["status"] is None
    assert any("B: FortiManager shows it offline" in w for w in g["warnings"])


def test_live_mode_marks_an_unreachable_firewall(fake):
    _pair(fake)
    fake.live_fail = {"A"}
    g = ndd.collect_live("Ent-1", ["A"], [_dev("A")])
    assert g["firewalls"][0]["live"]["state"] == "unreachable"
    assert any("couldn't read live link state" in w for w in g["warnings"])
    assert not [c for c in fake.calls if c == ("live_ipsec", "A")]


def test_live_mode_tunnel_read_failure_is_partial(fake):
    _pair(fake)
    fake.links = {"A": {"port5": {"link": True}}}
    fake.ipsec_fail = {"A"}
    g = ndd.collect_live("Ent-1", ["A"], [_dev("A")])
    assert g["firewalls"][0]["live"]["state"] == "partial"
    assert _pill(g, "A", "port5")["live"] == "up"
    assert any("tunnel state couldn't be read" in w for w in g["warnings"])


def test_collect_dispatches_on_mode(fake, monkeypatch):
    seen = []
    monkeypatch.setattr(ndd, "collect_live", lambda *a: seen.append("live") or {})
    monkeypatch.setattr(ndd, "collect_config", lambda *a: seen.append("cfg") or {})
    ndd.collect("Ent-1", ["A"], [], "live")
    ndd.collect("Ent-1", ["A"], [])
    assert seen == ["live", "cfg"]
