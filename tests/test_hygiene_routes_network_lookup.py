"""Tests for the Network Lookup endpoint."""

import json
import os
import time
from unittest.mock import patch

import pytest

from app.fmg_client import FMGError

URL = "/api/hygiene/adoms/TestADOM/network/lookup"


@pytest.fixture
def app():
    os.environ.setdefault("SECRET_KEY", "test-secret")
    os.environ.setdefault("FMG_PRIMARY_HOST", "127.0.0.1")
    from app import create_app

    return create_app()


_TEST_USERS = {"admin": {"password_hash": "$2b$12$placeholder", "role": "admin"}}


def _login(c, role="admin", tabs=None):
    with c.session_transaction() as sess:
        sess["user"] = "admin" if role == "admin" else "viewer1"
        sess["role"] = role
        sess["_csrf_token"] = "test-csrf"
        sess["login_at"] = int(time.time())
        if tabs is not None:
            sess["allowed_tabs"] = tabs


@pytest.fixture
def client(app):
    with (
        app.test_client() as c,
        patch("app.auth._load_users", return_value=_TEST_USERS),
    ):
        _login(c)
        yield c


def _post(client, payload, url=URL):
    return client.post(
        url,
        data=json.dumps(payload),
        content_type="application/json",
        headers={"X-CSRF-Token": "test-csrf"},
    )


IFACES = [
    {
        "name": "port1",
        "vdom": "root",
        "ip": "10.20.30.1 255.255.255.0",
        "status": "up",
        "secondaryip": [],
    }
]
ROUTES = [
    {
        "ip_mask": "10.20.30.0/24",
        "type": "static",
        "interface": "port2",
        "gateway": "10.0.0.1",
        "distance": 10,
        "vdom": "root",
    }
]


def _fake_client(devices, per_device):
    """per_device: {name: (interfaces|Exception, routes|Exception)}"""

    class Fake:
        def __init__(self):
            self.calls = []

        def get_devices(self, adom):
            return devices

        def get_device_interfaces_strict(self, adom, name):
            self.calls.append(name)
            v = per_device[name][0]
            if isinstance(v, Exception):
                raise v
            return v

        def get_device_routes_strict(self, adom, name):
            self.calls.append(name)
            v = per_device[name][1]
            if isinstance(v, Exception):
                raise v
            return v

    return Fake()


def _run(client, fake, payload):
    # The route lists devices with its own client; the live collector builds its
    # own per-device clients through app.fmg_helpers.make_client.
    with (
        patch("app.routes.hygiene_routes.make_client") as mc,
        patch("app.fmg_helpers.make_client") as mc2,
    ):
        mc.return_value.__enter__.return_value = fake
        mc2.return_value.__enter__.return_value = fake
        return _post(client, payload)


def test_network_lookup_owner_found(client):
    fake = _fake_client(
        [{"name": "FW-01"}, {"name": "FW-02"}],
        {"FW-01": (IFACES, []), "FW-02": ([], ROUTES)},
    )
    resp = _run(client, fake, {"network": "10.20.30.0/24"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["owner_devices"] == ["FW-01"]
    assert data["summary"].startswith("Directly attached on FW-01")
    assert data["checked"] == 2 and data["total_devices"] == 2


@pytest.mark.parametrize(
    "payload",
    [{}, {"network": 5}, {"network": "10.0.0.0/0"}, {"network": "2001:db8::/32"}],
)
def test_network_lookup_rejects_bad_input(client, payload):
    resp = _run(client, _fake_client([], {}), payload)
    assert resp.status_code == 400
    assert resp.get_json()["error"]


def test_network_lookup_host_bits_warning(client):
    fake = _fake_client([{"name": "FW-01"}], {"FW-01": ([], [])})
    data = _run(client, fake, {"network": "10.1.2.5/24"}).get_json()
    assert data["query"] == "10.1.2.0/24"
    assert data["warnings"]


def test_network_lookup_device_failure_is_unknown(client):
    fake = _fake_client(
        [{"name": "FW-01"}, {"name": "FW-02"}],
        {
            "FW-01": (IFACES, []),
            "FW-02": (FMGError("timeout"), FMGError("timeout")),
        },
    )
    data = _run(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert [u["device"] for u in data["unknown_devices"]] == ["FW-02"]
    assert data["checked"] == 1 and data["total_devices"] == 2


def test_network_lookup_one_call_failing_is_partial(client):
    fake = _fake_client(
        [{"name": "FW-01"}],
        {"FW-01": (IFACES, FMGError("routes timeout"))},
    )
    data = _run(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert [p["device"] for p in data["partial_devices"]] == ["FW-01"]
    assert data["owner_devices"] == ["FW-01"]
    assert data["unknown_devices"] == []


def test_network_lookup_offline_device_not_queried(client):
    fake = _fake_client(
        [{"name": "FW-01", "conn_status": 0}],
        {"FW-01": (IFACES, ROUTES)},
    )
    data = _run(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert fake.calls == []
    assert [u["device"] for u in data["unknown_devices"]] == ["FW-01"]
    assert data["owner_devices"] == []


def test_network_lookup_marks_ha_cluster(client):
    fake = _fake_client(
        [{"name": "FW-01", "ha_slave": [{"name": "a"}, {"name": "b"}]}],
        {"FW-01": (IFACES, [])},
    )
    data = _run(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert "HA cluster" in data["results"][0]["note"]


def test_network_lookup_device_list_failure_is_502(client):
    class Boom:
        def get_devices(self, adom):
            raise FMGError("fmg down")

    resp = _run(client, Boom(), {"network": "10.20.30.0/24"})
    assert resp.status_code in (500, 502)


def test_network_lookup_adom_access_denied(app):
    with app.test_client() as c:
        _login(c, role="viewer", tabs=["rule_hygiene"])
        with patch("app.groups.user_can_access_adom", return_value=False):
            resp = _post(c, {"network": "10.20.30.0/24"})
    assert resp.status_code == 403


def test_network_lookup_requires_tab(app):
    with app.test_client() as c:
        _login(c, role="viewer", tabs=["versions"])
        resp = _post(c, {"network": "10.20.30.0/24"})
    assert resp.status_code in (302, 401, 403)


def test_network_lookup_string_conn_status_is_online(client):
    fake = _fake_client(
        [{"name": "FW-01", "conn_status": "1"}],
        {"FW-01": (IFACES, [])},
    )
    data = _run(client, fake, {"network": "10.20.30.0/24"}).get_json()
    assert fake.calls and data["unknown_devices"] == []
    assert data["owner_devices"] == ["FW-01"]
