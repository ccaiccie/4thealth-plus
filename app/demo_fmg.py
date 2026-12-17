"""Synthetic FortiManager for demo mode (``DEMO_MODE=true``).

:class:`DemoFMG` is a drop-in for ``FMGClient._post`` (the same seam
:class:`app.synthetic_fmg.SyntheticFMG` and the fixture replay transport use),
so every real client method, cache and route runs unchanged against it.

It is a small, read-only :class:`~app.synthetic_fmg.SyntheticFMG` fleet: a few
ADOMs and a couple of dozen FortiGates, with VDOMs, HA members, policy packages
and objects, all derived from one seed so every page reload shows the same
estate. Names, serials and addresses are made up.

Read-only is enforced here, not only in the UI: any JSON-RPC method other than
``get`` (and the ``exec /sys/proxy/json`` read that FortiManager uses to reach a
FortiGate's REST API) is refused with FMG's "no permission" error and counted in
``refused``. Nothing in this module touches the network. Demo hosts end in
``.demo.invalid`` (a reserved TLD that never resolves) and :func:`is_demo_host`
is the check :class:`app.fmg_client.FMGClient` uses before it plugs this in.
"""

from __future__ import annotations

import re
import threading
from collections import Counter

from app.synthetic_fmg import SyntheticFMG, _err, _ok

DEMO_HOST_SUFFIX = ".demo.invalid"

_NO_PERMISSION = -11
_PROXY_URL = "/sys/proxy/json"
# Proxy resources a demo may read: FortiOS REST GETs only.
_PROXY_READ_PREFIXES = ("/api/v2/monitor/", "/api/v2/cmdb/", "/api/v2/log/")
_GROUP_URL = re.compile(r"^/dvmdb/adom/([^/]+)/group$")
# The three LAN ports SyntheticFMG gives every FortiGate (port1..port3).
_PORTS = range(1, 4)


def is_demo_host(host: str) -> bool:
    """True if *host* is a demo-only FortiManager address."""
    return isinstance(host, str) and host.strip().lower().endswith(DEMO_HOST_SUFFIX)


def _is_read(body: dict) -> bool:
    method = str(body.get("method", "")).lower()
    if method == "get":
        return True
    if method != "exec":
        return False
    params = body.get("params") or [{}]
    first = params[0] if isinstance(params[0], dict) else {}
    if first.get("url") != _PROXY_URL:
        return False
    data = first.get("data") or {}
    action = str(data.get("action", "get")).lower()
    resource = str(data.get("resource", ""))
    return action == "get" and resource.startswith(_PROXY_READ_PREFIXES)


class DemoFMG(SyntheticFMG):
    """A small, read-only synthetic FortiManager for demo mode."""

    def __init__(self, seed: int = 2026):
        super().__init__(
            adoms=3,
            devices=24,
            multi_vdom_fraction=0.25,
            packages_per_adom=4,
            rules_per_package=40,
            seed=seed,
            address_objects=120,
            address_groups=20,
            service_objects=40,
            vip_objects=12,
        )
        self.refused: Counter[str] = Counter()
        self._refused_lock = threading.Lock()

    def post(self, body: dict, timeout: int | None = None) -> dict:
        if not _is_read(body):
            params = body.get("params") or [{}]
            first = params[0] if isinstance(params[0], dict) else {}
            url = str(first.get("url", ""))
            with self._refused_lock:
                self.refused[f"{body.get('method', '')} {url}"] += 1
            return _err(
                body, url, _NO_PERMISSION, "Demo mode: FortiManager is read-only"
            )
        params = body.get("params") or [{}]
        first = params[0] if isinstance(params[0], dict) else {}
        url = str(first.get("url", ""))
        if str(body.get("method", "")).lower() == "get" and _GROUP_URL.match(url):
            # No device groups in the demo estate: an empty list, not an error.
            return _ok(body, url, [])
        return super().post(body, timeout)

    # Extra FortiOS answers the demo pages read that SyntheticFMG leaves out.
    def _proxy_payload(self, adom: str, device: str, resource: str):
        path = resource.split("?")[0]
        all_vdoms = "vdom=*" in resource
        dev = next((d for d in self._adoms.get(adom, []) if d["name"] == device), None)
        if dev is not None and path == "/api/v2/monitor/router/ipv4":
            return self._per_vdom(dev, all_vdoms, _demo_routes)
        if dev is not None and path == "/api/v2/monitor/system/interface":
            return self._per_vdom(dev, all_vdoms, _demo_link_status)
        if dev is not None and path == "/api/v2/monitor/vpn/ipsec":
            return []
        return super()._proxy_payload(adom, device, resource)

    @staticmethod
    def _per_vdom(dev: dict, all_vdoms: bool, build):
        if not all_vdoms:
            return build("root")
        return [{"vdom": v["name"], "results": build(v["name"])} for v in dev["vdom"]]


def _demo_routes(vdom: str) -> list[dict]:
    """Connected routes for port1..port3 plus a default route out of port1."""
    routes = [
        {
            "ip_version": 4,
            "type": "connect",
            "ip_mask": f"10.0.{k}.0/24",
            "distance": 0,
            "metric": 0,
            "gateway": "0.0.0.0",
            "interface": f"port{k}",
            "vdom": vdom,
        }
        for k in _PORTS
    ]
    routes.append(
        {
            "ip_version": 4,
            "type": "static",
            "ip_mask": "0.0.0.0/0",
            "distance": 10,
            "metric": 0,
            "gateway": "10.0.1.254",
            "interface": "port1",
            "vdom": vdom,
        }
    )
    return routes


def _demo_link_status(vdom: str) -> dict:
    """Live link state for port1..port3, keyed by name as FortiOS returns it."""
    return {
        f"port{k}": {
            "id": f"port{k}",
            "name": f"port{k}",
            "alias": "",
            "ip": f"10.0.{k}.1",
            "mask": 24,
            "link": True,
            "speed": 1000,
            "duplex": 1,
            "tx_packets": 0,
            "rx_packets": 0,
            "tx_bytes": 0,
            "rx_bytes": 0,
            "tx_errors": 0,
            "rx_errors": 0,
        }
        for k in _PORTS
    }


_backend: DemoFMG | None = None
_backend_lock = threading.Lock()


def get_backend() -> DemoFMG:
    """The one demo FortiManager shared by every client in this process."""
    global _backend
    with _backend_lock:
        if _backend is None:
            _backend = DemoFMG()
        return _backend
