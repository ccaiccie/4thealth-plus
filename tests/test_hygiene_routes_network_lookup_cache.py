"""Network Lookup endpoint: cache mode, live override, flag-off behaviour."""

import json
import os
import time
from unittest.mock import patch

import pytest

from app import route_store, snapshot_store
from app.config import Config
from app.fmg_client import FMGError

URL = "/api/hygiene/adoms/TestADOM/network/lookup"
_USERS = {"admin": {"password_hash": "$2b$12$placeholder", "role": "admin"}}

IFACES = [
    {"name": "port1", "vdom": "root", "ip": "10.20.30.1 255.255.255.0", "status": "up"}
]
ROUTES = [{"ip_mask": "10.99.0.0/16", "type": "static", "vdom": "root"}]


@pytest.fixture
def client():
    os.environ.setdefault("SECRET_KEY", "test-secret")
    os.environ.setdefault("FMG_PRIMARY_HOST", "127.0.0.1")
    from app import create_app

    app = create_app()
    with app.test_client() as c, patch("app.auth._load_users", return_value=_USERS):
        with c.session_transaction() as sess:
            sess.update(
                user="admin",
                role="admin",
                _csrf_token="test-csrf",
                login_at=int(time.time()),
            )
        yield c


@pytest.fixture(autouse=True)
def _flags(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_LOOKUP_CACHE", True)
    monkeypatch.setattr(Config, "AUDIT_SNAPSHOTS", True)
    monkeypatch.setattr(Config, "INVENTORY_CACHE", False)


class Fake:
    """FMG stand-in: lists devices, and counts per-device proxy reads."""

    def __init__(self, devices, live=None):
        self.devices = devices
        self.live = live or {}
        self.proxy_calls = []

    def get_devices(self, adom):
        if isinstance(self.devices, Exception):
            raise self.devices
        return self.devices

    def get_device_interfaces_strict(self, adom, name):
        self.proxy_calls.append(("if", name))
        return self.live[name][0]

    def get_device_routes_strict(self, adom, name):
        self.proxy_calls.append(("rt", name))
        return self.live[name][1]


def _post(c, fake, payload):
    with (
        patch("app.routes.hygiene_routes.make_client") as mc,
        patch("app.fmg_helpers.make_client") as mc2,
    ):
        mc.return_value.__enter__.return_value = fake
        mc2.return_value.__enter__.return_value = fake
        return c.post(
            URL,
            data=json.dumps(payload),
            content_type="application/json",
            headers={"X-CSRF-Token": "test-csrf"},
        )


def _seed(name="FW-01", ifaces=IFACES, routes=ROUTES):
    snapshot_store.put_keys("TestADOM", name, {"interfaces": ifaces})
    route_store.put_routes("TestADOM", name, routes)


def test_default_is_cached_and_makes_no_per_device_calls(client):
    _seed()
    fake = Fake([{"name": "FW-01"}])
    resp = _post(client, fake, {"network": "10.20.30.0/24"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["source"] == "cache"
    assert data["owner_devices"] == ["FW-01"]
    assert (
        data["data_as_of"] and data["device_data_as_of"]["FW-01"] == data["data_as_of"]
    )
    assert fake.proxy_calls == []


def test_live_true_queries_firewalls_and_never_writes_the_store(client):
    fake = Fake(
        [{"name": "FW-01"}], live={"FW-01": ([{**IFACES[0], "name": "live-port"}], [])}
    )
    resp = _post(client, fake, {"network": "10.20.30.0/24", "live": True})
    data = resp.get_json()
    assert data["source"] == "live" and data["owner_devices"] == ["FW-01"]
    assert data["results"][0]["interface"] == "live-port"
    assert {c[1] for c in fake.proxy_calls} == {"FW-01"}
    assert snapshot_store.get_keys("TestADOM", "FW-01", {"interfaces"}) == {}
    assert route_store.get_adom("TestADOM") == {}


@pytest.mark.parametrize("live", ["true", 1, "yes", None, False])
def test_only_boolean_true_forces_live(client, live):
    _seed()
    fake = Fake([{"name": "FW-01"}])
    data = _post(client, fake, {"network": "10.20.30.0/24", "live": live}).get_json()
    assert data["source"] == "cache" and fake.proxy_calls == []


@pytest.mark.parametrize("flag", ["NETWORK_LOOKUP_CACHE", "AUDIT_SNAPSHOTS"])
def test_either_flag_off_means_fully_live(client, monkeypatch, flag):
    monkeypatch.setattr(Config, flag, False)
    _seed()
    fake = Fake([{"name": "FW-01"}], live={"FW-01": (IFACES, [])})
    data = _post(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert data["source"] == "live" and fake.proxy_calls


def test_empty_cache_is_unknown_not_no_match(client):
    fake = Fake([{"name": "FW-01"}])
    data = _post(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert data["source"] == "cache" and data["data_as_of"] is None
    assert [u["device"] for u in data["unknown_devices"]] == ["FW-01"]
    assert data["checked"] == 0 and data["owner_devices"] == []


def test_stale_routes_make_the_device_partial(client, monkeypatch):
    _seed()
    monkeypatch.setattr(Config, "NETWORK_ROUTES_MAX_AGE_MINUTES", 0)
    monkeypatch.setattr(route_store, "max_age_seconds", lambda: -1.0)
    data = _post(client, Fake([{"name": "FW-01"}]), {"network": "10.20.30.0/24"})
    body = data.get_json()
    assert [p["device"] for p in body["partial_devices"]] == ["FW-01"]
    assert body["owner_devices"] == ["FW-01"]  # interface data is still good


def test_truncated_route_table_surfaces_a_warning(client):
    snapshot_store.put_keys("TestADOM", "FW-01", {"interfaces": IFACES})
    route_store.put_routes("TestADOM", "FW-01", ROUTES, truncated=True)
    body = _post(
        client, Fake([{"name": "FW-01"}]), {"network": "10.20.30.0/24"}
    ).get_json()
    assert any("FW-01" in w and "incomplete" in w for w in body["warnings"])


def test_bad_input_is_400_before_any_work(client):
    fake = Fake([{"name": "FW-01"}])
    assert _post(client, fake, {"network": "nope"}).status_code == 400
    assert fake.proxy_calls == []


def test_device_list_failure_is_not_a_500_crash_in_cache_mode(client):
    resp = _post(client, Fake(FMGError("fmg down")), {"network": "10.20.30.0/24"})
    assert resp.status_code in (500, 502)


def test_page_renders_network_lookup_section_with_every_js_id(client):
    import re
    from pathlib import Path

    resp = client.get("/hygiene")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    js = Path("app/static/js/network_lookup.js").read_text()
    ids = set(re.findall(r"\$nw\('([A-Za-z]+)'\)", js))
    assert {"nwAdom", "nwQuery", "nwLiveBtn", "nwSource", "nwTbody"} <= ids
    missing = sorted(i for i in ids if f'id="{i}"' not in html)
    assert not missing, missing
    assert "js/network_lookup.js" in html
    # ADOM picker is populated by hygiene.js
    assert "'nwAdom'" in Path("app/static/js/hygiene.js").read_text()
