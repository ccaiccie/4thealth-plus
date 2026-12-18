"""Network Diagram routes: page, ADOM and device lists, build validation."""

import json
import os
import time
from unittest.mock import patch

import pytest

from app import network_diagram_data
from app.fmg_client import FMGError

BUILD = "/api/diagram/adoms/Ent-1/build"

_TEST_USERS = {
    "admin": {"password_hash": "$2b$12$placeholder", "role": "admin"},
    "viewer1": {"password_hash": "$2b$12$placeholder", "role": "viewer"},
}


@pytest.fixture
def app():
    os.environ.setdefault("SECRET_KEY", "test-secret")
    os.environ.setdefault("FMG_PRIMARY_HOST", "127.0.0.1")
    from app import create_app

    return create_app()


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


def _post(client, payload, url=BUILD):
    return client.post(
        url,
        data=json.dumps(payload),
        content_type="application/json",
        headers={"X-CSRF-Token": "test-csrf"},
    )


class Fake:
    def __init__(self, devices=None, adoms=None, exc=None):
        self.devices = devices or []
        self.adoms = adoms or []
        self.exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def get_devices(self, adom):
        if self.exc:
            raise self.exc
        return self.devices

    def get_adoms(self):
        if self.exc:
            raise self.exc
        return self.adoms


def _routes():
    return "app.routes.network_diagram_routes.make_client"


def test_page_renders_with_footer(client):
    resp = client.get("/network-diagram")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "CIP-011" in body
    assert "js/network_diagram.js" in body


def test_footer_comes_from_config(client, monkeypatch):
    from app.config import Config

    monkeypatch.setattr(Config, "NETWORK_DIAGRAM_FOOTER", "Internal use only")
    assert "Internal use only" in client.get("/network-diagram").get_data(as_text=True)


def test_tab_is_registered():
    import app.routes.network_diagram_routes  # noqa: F401
    from app import registry

    entry = registry.get_registry()["network_diagram"]
    assert entry["endpoint"] == "network_diagram.network_diagram_page"
    assert "Network Diagram" in registry.known_tabs()["network_diagram"]


def test_viewer_without_the_tab_is_refused(client):
    _login(client, role="viewer", tabs=["dashboard"])
    assert client.get("/api/diagram/adoms").status_code == 403
    assert _post(client, {"devices": ["A"]}).status_code == 403


def test_adom_list_drops_forti_adoms(client):
    adoms = [{"name": "Ent-1"}, {"name": "FortiAnalyzer"}, {"name": "root"}]
    with (
        patch(_routes(), return_value=Fake(adoms=adoms)),
        patch("app.inventory.adoms", side_effect=lambda c: c.get_adoms()),
    ):
        resp = client.get("/api/diagram/adoms")
    assert resp.status_code == 200
    assert [a["name"] for a in resp.get_json()] == ["Ent-1", "root"]


def test_adom_list_is_filtered_for_restricted_users(client):
    _login(client, role="viewer", tabs=["network_diagram"])
    adoms = [{"name": "Ent-1"}, {"name": "Ent-2"}]
    with (
        patch(_routes(), return_value=Fake(adoms=adoms)),
        patch("app.inventory.adoms", side_effect=lambda c: c.get_adoms()),
        patch("app.groups.get_allowed_adoms", return_value={"Ent-2"}),
        patch("app.groups.get_allowed_tabs", return_value={"network_diagram"}),
    ):
        resp = client.get("/api/diagram/adoms")
    assert resp.status_code == 200
    assert [a["name"] for a in resp.get_json()] == ["Ent-2"]


def test_devices_lists_picker_rows(client):
    devices = [
        {
            "name": "B",
            "platform_str": "FortiGate-200F",
            "os_ver": 7,
            "mr": 4,
            "patch": 8,
            "conf_status": 1,
        },
        {
            "name": "A",
            "platform_str": "FortiGate-60F",
            "os_ver": 7,
            "mr": 2,
            "patch": 11,
            "ha_mode": 1,
        },
    ]
    with (
        patch(_routes(), return_value=Fake(devices=devices)),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
    ):
        resp = client.get("/api/diagram/adoms/Ent-1/devices")
    rows = resp.get_json()
    assert [r["name"] for r in rows] == ["A", "B"]
    assert rows[0]["ha"] == "a-p" and rows[1]["in_sync"] is True


def test_devices_upstream_error_is_generic(client):
    with (
        patch(_routes(), return_value=Fake(exc=FMGError("secret detail", code=-11))),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
    ):
        resp = client.get("/api/diagram/adoms/Ent-1/devices")
    assert resp.status_code == 502
    assert "secret detail" not in resp.get_data(as_text=True)


def test_adom_access_is_checked(client):
    _login(client, role="viewer", tabs=["network_diagram"])
    with patch("app.groups.user_can_access_adom", return_value=False):
        assert client.get("/api/diagram/adoms/Ent-1/devices").status_code == 403
        assert _post(client, {"devices": ["A"]}).status_code == 403
        assert _post(client, {"format": "html"}, url=EXPORT_LOG).status_code == 403


@pytest.mark.parametrize(
    "payload, status, text",
    [
        ({}, 400, "list of firewall names"),
        ({"devices": "A"}, 400, "list of firewall names"),
        ({"devices": [1]}, 400, "list of firewall names"),
        ({"devices": [" "]}, 400, "at least one"),
        ({"devices": ["A"], "mode": "x"}, 400, "mode must be"),
    ],
)
def test_build_validation(client, payload, status, text):
    resp = _post(client, payload)
    assert resp.status_code == status
    assert text in resp.get_json()["error"]


def test_build_limits_selection(client):
    names = [f"F{i}" for i in range(network_diagram_data.MAX_SELECTED + 1)]
    resp = _post(client, {"devices": names})
    assert resp.status_code == 400
    assert "Pick up to" in resp.get_json()["error"]


def test_build_unknown_device_is_404(client):
    with (
        patch(_routes(), return_value=Fake(devices=[{"name": "A"}])),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
    ):
        resp = _post(client, {"devices": ["A", "Z"]})
    assert resp.status_code == 404
    assert "Z" in resp.get_json()["error"]


def test_build_returns_graph(client):
    graph = {"adom": "Ent-1", "firewalls": [], "links": []}
    with (
        patch(_routes(), return_value=Fake(devices=[{"name": "A"}])),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
        patch.object(network_diagram_data, "collect_config", return_value=graph) as cc,
    ):
        resp = _post(client, {"devices": ["A"], "mode": "config"})
    assert resp.status_code == 200
    assert resp.get_json() == graph
    assert cc.call_args.args[:2] == ("Ent-1", ["A"])


def test_build_live_mode_reads_live_state(client):
    graph = {"adom": "Ent-1", "mode": "live", "firewalls": [], "links": []}
    with (
        patch(_routes(), return_value=Fake(devices=[{"name": "A"}])),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
        patch.object(network_diagram_data, "collect_live", return_value=graph) as cl,
        patch.object(network_diagram_data, "collect_config") as cc,
    ):
        resp = _post(client, {"devices": ["A"], "mode": "live"})
    assert resp.status_code == 200
    assert resp.get_json()["mode"] == "live"
    assert cl.call_args.args[:2] == ("Ent-1", ["A"])
    cc.assert_not_called()


def test_build_internal_error_is_generic(client):
    with (
        patch(_routes(), return_value=Fake(devices=[{"name": "A"}])),
        patch("app.inventory.devices", side_effect=lambda c, a: c.get_devices(a)),
        patch.object(
            network_diagram_data,
            "collect_config",
            side_effect=RuntimeError("boom /etc"),
        ),
    ):
        resp = _post(client, {"devices": ["A"]})
    assert resp.status_code == 500
    assert "boom" not in resp.get_data(as_text=True)


def test_build_needs_csrf(client):
    resp = client.post(
        BUILD, data=json.dumps({"devices": ["A"]}), content_type="application/json"
    )
    assert resp.status_code in (400, 403)


# ── Export ────────────────────────────────────────────────────────────────────

EXPORT_LOG = "/api/diagram/adoms/Ent-1/export-log"


def test_page_offers_export_and_loads_the_builder(client):
    body = client.get("/network-diagram").get_data(as_text=True)
    assert 'id="ndExportHtml"' in body and 'id="ndExportPdf"' in body
    assert 'id="ndExportPrint"' in body
    assert "js/network_diagram_export.js" in body
    assert body.index("network_diagram_export.js") < body.index("js/network_diagram.js")


def test_export_log_writes_a_log_line_and_changes_nothing(client):
    with (
        patch("app.routes.network_diagram_routes.app_log") as log,
        patch(_routes()) as make,
    ):
        resp = _post(
            client,
            {
                "format": "pdf",
                "devices": ["FW-A", " ", 7],
                "mode": "live",
                "hide_ips": True,
            },
            url=EXPORT_LOG,
        )
    assert resp.status_code == 204
    make.assert_not_called()  # no FortiManager call
    kwargs = log.call_args.kwargs
    assert kwargs["by"] == "admin" and kwargs["adom"] == "Ent-1"
    assert (kwargs["format"], kwargs["mode"], kwargs["hide_ips"]) == (
        "pdf",
        "live",
        True,
    )
    assert kwargs["devices"] == ["FW-A"]


@pytest.mark.parametrize(
    "payload, text",
    [
        ({}, "format must be"),
        ({"format": "docx"}, "format must be"),
        ({"format": "html", "mode": "x"}, "mode must be"),
        ({"format": "html", "devices": "FW-A"}, "list of firewall names"),
    ],
)
def test_export_log_validation(client, payload, text):
    resp = _post(client, payload, url=EXPORT_LOG)
    assert resp.status_code == 400
    assert text in resp.get_json()["error"]


def test_export_log_needs_csrf(client):
    resp = client.post(
        EXPORT_LOG, data=json.dumps({"format": "html"}), content_type="application/json"
    )
    assert resp.status_code in (400, 403)
