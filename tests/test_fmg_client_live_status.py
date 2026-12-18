"""FMGClient live reads for the Network Diagram: link state and IPsec tunnels."""

from unittest.mock import patch

import pytest

from app.fmg_client import FMGClient, FMGError


def _make_client():
    c = FMGClient.__new__(FMGClient)
    c.base_url = "https://fmg.test/jsonrpc"
    c.token = "tok"
    c.session = None
    c.verify_ssl = False
    c._req_id = 0
    return c


def _proxy(payload, rpc_code=0, http_status=200, **extra):
    return {
        "rpc_code": rpc_code,
        "http_status": http_status,
        "payload": payload,
        **extra,
    }


def test_link_status_reads_every_vdom():
    payload = [
        {
            "vdom": "root",
            "results": {"wan1": {"name": "wan1", "link": True, "speed": 1000}},
        },
        {
            "vdom": "ot",
            "results": {
                "port7": {"name": "port7", "link": False},
                "nolink": {"name": "nolink"},
            },
        },
    ]
    c = _make_client()
    with patch.object(c, "_proxy", return_value=_proxy(payload)) as p:
        out = c.get_device_link_status("Ent-1", "FW-1")
    assert out == {
        "wan1": {"link": True, "vdom": "root", "speed": 1000},
        "port7": {"link": False, "vdom": "ot", "speed": None},
    }
    resource = p.call_args.args[2]
    assert resource.startswith("/api/v2/monitor/system/interface?vdom=*")
    assert "include_vlan=true" in resource


def test_link_status_accepts_a_single_vdom_dict_and_lists():
    c = _make_client()
    with patch.object(
        c, "_proxy", return_value=_proxy({"port1": {"name": "port1", "link": 1}})
    ):
        assert c.get_device_link_status("A", "F")["port1"]["vdom"] == "root"
    payload = [{"vdom": "root", "results": [{"id": "port2", "link": False}]}]
    with patch.object(c, "_proxy", return_value=_proxy(payload)):
        assert c.get_device_link_status("A", "F") == {
            "port2": {"link": False, "vdom": "root", "speed": None}
        }


@pytest.mark.parametrize(
    "answer",
    [
        _proxy({}, http_status=502, proxy_error={"code": -6, "message": "No tunnel"}),
        _proxy([], rpc_code=-11),
        _proxy([], http_status=403),
        _proxy("nope"),
    ],
)
def test_link_status_raises_when_it_cant_ask(answer):
    c = _make_client()
    with patch.object(c, "_proxy", return_value=answer), pytest.raises(FMGError):
        c.get_device_link_status("A", "F")


def test_ipsec_status_is_a_strict_all_vdom_list():
    payload = [{"vdom": "root", "results": [{"name": "hq", "proxyid": []}]}]
    c = _make_client()
    with patch.object(c, "_proxy", return_value=_proxy(payload)) as p:
        rows = c.get_device_ipsec_status("A", "F")
    assert rows == [{"name": "hq", "proxyid": [], "vdom": "root"}]
    assert p.call_args.args[2] == "/api/v2/monitor/vpn/ipsec?vdom=*"
    with (
        patch.object(c, "_proxy", return_value=_proxy([], rpc_code=-11)),
        pytest.raises(FMGError),
    ):
        c.get_device_ipsec_status("A", "F")
