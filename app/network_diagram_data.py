"""Network Diagram data: firewall config from FortiManager for the diagram engine.

``collect_config`` reads every firewall in the ADOM that the diagram needs:

* the selected firewalls: interfaces, IPsec phase1 tunnels and SD-WAN members;
* the other firewalls in the ADOM (up to ``PEER_SCAN_LIMIT``): interfaces only,
  so ``app.network_diagram`` can find one-hop peers on a shared subnet or at the
  far end of a tunnel.

Config mode reads FortiManager's device database (``/pm/config/device/...``),
so an offline firewall still draws. If FMG's database read fails for a firewall,
the same data is read from the FortiGate through FMG's proxy and the diagram
says so. Every call is a read.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from app import network_diagram
from app.fmg_client import normalize_sync_status
from app.fmg_helpers import format_fortios_version

logger = logging.getLogger(__name__)

MAX_SELECTED = 12
PEER_SCAN_LIMIT = 60
WORKERS = 8


class UnknownDevices(ValueError):
    """Some selected names are not firewalls in this ADOM."""

    def __init__(self, names: list[str]):
        super().__init__(", ".join(names))
        self.names = names


def _make_client():
    from app.fmg_helpers import make_client

    return make_client()


def device_summary(record: dict) -> dict:
    """The picker's view of one dvmdb device record."""
    synced = normalize_sync_status([record])[0] if isinstance(record, dict) else {}
    return {
        "name": str(record.get("name") or ""),
        "model": str(record.get("platform_str") or record.get("platform") or ""),
        "version": format_fortios_version(record, unknown=""),
        "ha": network_diagram.ha_mode(record),
        "vdoms": _vdom_names(record),
        "in_sync": _in_sync(synced),
    }


def _vdom_names(record: dict) -> list[str]:
    names = []
    for v in record.get("vdom") or []:
        name = v.get("name") if isinstance(v, dict) else v
        if name:
            names.append(str(name))
    return names or ["root"]


def _in_sync(synced: dict) -> bool | None:
    status = synced.get("conf_status")
    if status == "insync":
        return True
    if status in ("outofsync", "modified"):
        return False
    return None


def _ha_members(record: dict) -> list[str]:
    members = []
    for m in record.get("ha_slave") or []:
        if isinstance(m, dict) and m.get("name"):
            members.append(str(m["name"]))
    return members


def _base(record: dict) -> dict:
    synced = normalize_sync_status([record])[0]
    mgmt = record.get("mgt_vdom")
    mgmt = mgmt[0] if isinstance(mgmt, list) and mgmt else mgmt
    return {
        "name": str(record.get("name") or ""),
        "model": str(record.get("platform_str") or record.get("platform") or ""),
        "version": format_fortios_version(record, unknown=""),
        "ha": {"mode": network_diagram.ha_mode(record), "members": _ha_members(record)},
        "in_sync": _in_sync(synced),
        "mgmt_vdom": str(mgmt or "root"),
        "vdoms": _vdom_names(record),
        "interfaces": [],
        "ipsec": [],
        "sdwan": [],
        "source": "fmg",
        "error": None,
        "online": _online(record),
    }


def _online(record: dict) -> bool | None:
    """dvmdb ``conn_status``: 1 is connected. None when FMG doesn't say."""
    status = record.get("conn_status", record.get("connection_status"))
    try:
        return int(status) == 1
    except (TypeError, ValueError):
        return None


def _read_one(adom: str, record: dict, full: bool) -> tuple[dict, str | None]:
    """One firewall's config. Returns (record, warning or None)."""
    out = _base(record)
    name = out["name"]
    try:
        with _make_client() as client:
            try:
                out["interfaces"] = client.get_device_db_interfaces(name)
            except Exception as exc:
                logger.info(
                    "Network Diagram: device DB read failed for %s: %s", name, exc
                )
                return _read_proxy(client, adom, out, full)
            if full:
                for vdom in out["vdoms"]:
                    try:
                        out["ipsec"] += client.get_device_db_ipsec_phase1(name, vdom)
                    except Exception as exc:
                        logger.info(
                            "Network Diagram: IPsec read failed for %s/%s: %s",
                            name,
                            vdom,
                            exc,
                        )
                    try:
                        out["sdwan"] += client.get_device_db_sdwan_members(name, vdom)
                    except Exception:
                        pass  # SD-WAN not configured answers as an error on some builds
    except Exception as exc:
        logger.warning(
            "Network Diagram: FortiManager read failed for %s: %s", name, exc
        )
        out["error"] = "unreadable"
        return out, f"{name}: couldn't read its interfaces from FortiManager."
    return out, None


def _read_proxy(client, adom: str, out: dict, full: bool) -> tuple[dict, str | None]:
    name = out["name"]
    out["source"] = "device"
    try:
        out["interfaces"] = client.get_device_interfaces_strict(adom, name)
    except Exception as exc:
        logger.warning(
            "Network Diagram: proxy interface read failed for %s: %s", name, exc
        )
        out["error"] = "unreadable"
        return (
            out,
            f"{name}: couldn't read its interfaces from FortiManager or the device.",
        )
    if full:
        out["ipsec"] = client.get_device_ipsec_phase1(adom, name)
    return out, (
        f"{name}: FortiManager's device database didn't answer, so this was read "
        "from the device through FortiManager."
    )


def collect(
    adom: str, selected: list[str], devices: list[dict], mode: str = "config"
) -> dict:
    """The diagram for *mode*: ``"config"`` or ``"live"``."""
    if mode == "live":
        return collect_live(adom, selected, devices)
    return collect_config(adom, selected, devices)


def collect_config(adom: str, selected: list[str], devices: list[dict]) -> dict:
    """Read config for *selected* (names) and peer candidates from *devices*.

    *devices* is the ADOM's dvmdb device list. Raises :class:`UnknownDevices`
    if a selected name is not in it. Returns the graph from
    :func:`app.network_diagram.build_graph`.
    """
    by_name = {
        str(d.get("name")): d for d in devices if isinstance(d, dict) and d.get("name")
    }
    wanted = list(dict.fromkeys(n for n in selected if n))
    missing = [n for n in wanted if n not in by_name]
    if missing:
        raise UnknownDevices(missing)
    others = [n for n in sorted(by_name) if n not in wanted]
    warnings: list[str] = []
    if len(others) > PEER_SCAN_LIMIT:
        warnings.append(
            f"Peers were looked for among the first {PEER_SCAN_LIMIT} of the "
            f"{len(others)} other firewalls in {adom}."
        )
        others = others[:PEER_SCAN_LIMIT]

    jobs = [(by_name[n], True) for n in wanted] + [(by_name[n], False) for n in others]
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(lambda job: _read_one(adom, *job), jobs))

    chosen, peers = [], []
    for (_record, full), (out, warning) in zip(jobs, results, strict=True):
        if warning and full:
            # Peer candidates are read quietly: only the selected firewalls warn.
            warnings.append(warning)
        (chosen if full else peers).append(out)
    online = {r["name"]: r.get("online") for r in chosen + peers}

    graph = network_diagram.build_graph(
        adom,
        chosen,
        peers,
        mode="config",
        generated=datetime.now(UTC).isoformat(timespec="seconds"),
        warnings=warnings,
    )
    for fw in graph["firewalls"]:
        fw["online"] = online.get(fw["id"])
    return graph


def _read_live(adom: str, name: str, online: bool | None) -> tuple[dict, str | None]:
    """One firewall's live link and tunnel state through FMG's proxy."""
    if online is False:
        return {"state": "offline"}, (
            f"{name}: FortiManager shows it offline, so it's drawn from config."
        )
    try:
        with _make_client() as client:
            try:
                links = client.get_device_link_status(adom, name)
            except Exception as exc:
                logger.info(
                    "Network Diagram: live link read failed for %s: %s", name, exc
                )
                return {"state": "unreachable"}, (
                    f"{name}: couldn't read live link state through FortiManager, "
                    "so it's drawn from config."
                )
            try:
                tunnels = client.get_device_ipsec_status(adom, name)
            except Exception as exc:
                logger.info(
                    "Network Diagram: live IPsec read failed for %s: %s", name, exc
                )
                return {"state": "partial", "links": links, "tunnels": None}, (
                    f"{name}: ports show live state, but tunnel state couldn't be "
                    "read, so tunnels are drawn from config."
                )
    except Exception as exc:
        logger.warning("Network Diagram: live read failed for %s: %s", name, exc)
        return {"state": "unreachable"}, (
            f"{name}: couldn't reach FortiManager for live state, so it's drawn "
            "from config."
        )
    return {"state": "ok", "links": links, "tunnels": tunnels}, None


def collect_live(adom: str, selected: list[str], devices: list[dict]) -> dict:
    """The config diagram, then live link and tunnel state for every firewall drawn.

    The topology still comes from FortiManager's config (see
    :func:`collect_config`). Then each firewall on the diagram, selected or a
    pulled-in peer, is asked for its interface link state and IPsec tunnel
    state through FMG's proxy. A firewall FMG shows offline isn't asked; it and
    any firewall that doesn't answer stay in config view with a marker. Every
    call is a read.
    """
    graph = collect_config(adom, selected, devices)
    names = [fw["id"] for fw in graph["firewalls"]]
    online = {fw["id"]: fw.get("online") for fw in graph["firewalls"]}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(lambda n: _read_live(adom, n, online.get(n)), names))
    live = {}
    for name, (info, warning) in zip(names, results, strict=True):
        live[name] = info
        if warning:
            graph["warnings"].append(warning)
    graph["generated"] = datetime.now(UTC).isoformat(timespec="seconds")
    return network_diagram.apply_live(graph, live)
