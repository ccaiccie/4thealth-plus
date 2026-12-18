"""Network Diagram engine: firewall interface config in, topology graph out.

Pure: no FortiManager calls, no Flask. ``app.network_diagram_data`` gathers the
per-firewall records and this module turns them into the graph JSON the
Network Diagram page draws (see ``docs/network-diagram.md``).

Input, one record per firewall::

    {"name", "model", "version", "ha": {"mode", "members"}, "in_sync",
     "mgmt_vdom", "vdoms": [names], "source", "error",
     "interfaces": [raw FMG/FortiOS interface dicts],
     "ipsec": [raw phase1-interface dicts], "sdwan": [{"zone", "interface"}]}

Raw interface and phase1 dicts may come from the FortiManager device database
(``ip`` as ``["a.b.c.d", "m.m.m.m"]``, list-valued ``vdom``/``interface``) or
from the FortiGate REST API through the FMG proxy (``ip`` as one string);
:func:`normalize_interface` and :func:`normalize_phase1` accept both.

Matching rules (from the design plan):

* Subnet links use exact network equality. Only point-to-point sized subnets
  (/30, /31) or subnets where every end has the ``wan`` role are linked; a
  LAN-sized subnet shared by two firewalls is reported as a warning, because
  the same private range is often reused at separate sites.
* An IPsec tunnel links two firewalls when its remote gateway is an interface
  address of the other firewall; otherwise it is a stub labelled with the
  remote gateway, or "dial-up" for a dial-up (``dynamic``) tunnel.
* Peers (firewalls that were not selected) are pulled in one hop only.
* Selected firewalls with no path between them get a generic cloud.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from itertools import pairwise

# Point-to-point sized subnets link without any other hint.
P2P_MIN_PREFIX = 30
# Above this many addressed interfaces, the page collapses VLAN sub-stems.
COLLAPSE_VLANS_OVER = 40

# Interface types drawn as their own pill (anything else shows as "other").
KNOWN_TYPES = {
    "physical",
    "vlan",
    "aggregate",
    "redundant",
    "loopback",
    "tunnel",
    "vdom-link",
    "switch",
    "hard-switch",
    "vap-switch",
    "wl-mesh",
    "fext-wan",
    "vxlan",
    "geneve",
    "emac-vlan",
    "ssl",
}
# Types that list member ports.
_GROUP_TYPES = {"aggregate", "redundant", "switch", "hard-switch"}

_HA_MODES = {
    "1": "a-p",
    "2": "a-a",
    "a-p": "a-p",
    "ap": "a-p",
    "active-passive": "a-p",
    "a-a": "a-a",
    "aa": "a-a",
    "active-active": "a-a",
}

_NATURAL = re.compile(r"(\d+)")


# ── Small helpers ─────────────────────────────────────────────────────────────


def _text(value) -> str:
    """FMG often wraps single values in a one-item list; unwrap and stringify."""
    if isinstance(value, list):
        value = value[0] if value else ""
    if value is None:
        return ""
    return str(value).strip()


def _names(value) -> list[str]:
    """A list of names from a list, a space-separated string or a FortiOS table."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [v for v in value.split() if v]
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, dict):
                name = _text(item.get("interface-name") or item.get("name"))
            else:
                name = _text(item)
            if name:
                out.append(name)
        return out
    return [_text(value)] if _text(value) else []


def _natural_key(name: str):
    return [int(p) if p.isdigit() else p.lower() for p in _NATURAL.split(name)]


def parse_ipv4(raw) -> ipaddress.IPv4Interface | None:
    """An IPv4 interface address from FMG or FortiOS notation, or None.

    Accepts ``"a.b.c.d m.m.m.m"``, ``"a.b.c.d/nn"`` and ``["a.b.c.d", "m.m.m.m"]``.
    ``0.0.0.0`` (no address) and anything unparsable give None.
    """
    if isinstance(raw, (list, tuple)):
        parts = [str(p).strip() for p in raw if str(p).strip()]
    elif isinstance(raw, str):
        parts = raw.replace("/", " /").split()
    else:
        return None
    if not parts:
        return None
    if len(parts) == 2 and parts[1].startswith("/"):
        text = parts[0] + parts[1]
    elif len(parts) >= 2:
        text = f"{parts[0]}/{parts[1]}"
    else:
        text = parts[0]
    try:
        iface = ipaddress.IPv4Interface(text)
    except ValueError:
        return None
    if iface.ip == ipaddress.IPv4Address("0.0.0.0"):
        return None
    return iface


def _addr(iface: ipaddress.IPv4Interface | None) -> dict | None:
    if iface is None:
        return None
    return {"ip": iface.with_prefixlen, "network": str(iface.network)}


def _status(value) -> str:
    """``up``/``down``. FMG without ``verbose`` sends 1/0; FortiOS sends strings."""
    text = _text(value).lower()
    if text in ("down", "0", "disable"):
        return "down"
    return "up"


def _type(value) -> str:
    text = _text(value).lower()
    return text if text in KNOWN_TYPES else ("other" if text else "physical")


def _has_v6(raw: dict) -> bool:
    v6 = raw.get("ipv6")
    if not isinstance(v6, dict):
        return False
    addr = _text(v6.get("ip6-address"))
    return bool(addr) and not addr.startswith("::/")


def ha_mode(record: dict) -> str | None:
    """``"a-p"``, ``"a-a"`` or None (standalone) from a dvmdb ``ha_mode``."""
    return _HA_MODES.get(_text(record.get("ha_mode")).lower())


# ── Normalizing raw config ────────────────────────────────────────────────────


def normalize_interface(raw: dict, default_vdom: str = "root") -> dict | None:
    """One interface in the diagram's shape, or None if it has no name."""
    if not isinstance(raw, dict):
        return None
    name = _text(raw.get("name"))
    if not name:
        return None
    primary = parse_ipv4(raw.get("ip"))
    secondary = []
    for entry in raw.get("secondaryip") or []:
        if isinstance(entry, dict):
            addr = _addr(parse_ipv4(entry.get("ip")))
            if addr:
                secondary.append(addr)
    try:
        vlan_id = int(_text(raw.get("vlanid")) or 0) or None
    except ValueError:
        vlan_id = None
    kind = _type(raw.get("type"))
    return {
        "name": name,
        "type": kind,
        "vdom": _text(raw.get("vdom")) or default_vdom,
        "parent": _text(raw.get("interface")) or None,
        "vlan_id": vlan_id,
        "members": _names(raw.get("member")) if kind in _GROUP_TYPES else [],
        "ip": primary.with_prefixlen if primary else None,
        "network": str(primary.network) if primary else None,
        "secondary": secondary,
        "status": _status(raw.get("status")),
        "role": _text(raw.get("role")).lower() or None,
        "alias": _text(raw.get("alias")),
        "description": _text(raw.get("description")),
        "allowaccess": _names(raw.get("allowaccess")),
        "mode": _text(raw.get("mode")).lower() or None,
        "v6": _has_v6(raw),
    }


def normalize_phase1(raw: dict, default_vdom: str = "root") -> dict | None:
    """One IPsec phase1-interface: name, vdom, interface, remote_gw, dialup."""
    if not isinstance(raw, dict):
        return None
    name = _text(raw.get("name"))
    if not name:
        return None
    kind = _text(raw.get("type")).lower()
    remote = _text(raw.get("remote-gw"))
    if remote in ("", "0.0.0.0"):
        remote = _text(raw.get("remotegw-ddns"))
    return {
        "name": name,
        "vdom": _text(raw.get("vdom")) or default_vdom,
        "interface": _text(raw.get("interface")) or None,
        "remote_gw": remote or None,
        # FMG without verbose sends the type as an int; 1 is "dynamic" there.
        "dialup": kind in ("dynamic", "1"),
    }


# ── Graph ─────────────────────────────────────────────────────────────────────


class _Union:
    def __init__(self):
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def join(self, a: str, b: str) -> None:
        self.parent[self.find(a)] = self.find(b)


def _end(fw: str, iface: str | None) -> dict:
    return {"fw": fw, "iface": iface}


def _prepare(record: dict) -> dict:
    """Normalize one firewall record's interfaces, tunnels and SD-WAN members."""
    mgmt = _text(record.get("mgmt_vdom")) or "root"
    interfaces = []
    seen = set()
    for raw in record.get("interfaces") or []:
        iface = normalize_interface(raw, mgmt)
        if iface and iface["name"] not in seen:
            seen.add(iface["name"])
            interfaces.append(iface)
    tunnels = [
        t
        for t in (normalize_phase1(r, mgmt) for r in record.get("ipsec") or [])
        if t is not None
    ]
    zones = {}
    for entry in record.get("sdwan") or []:
        if isinstance(entry, dict) and entry.get("interface"):
            zones[_text(entry.get("interface"))] = _text(entry.get("zone")) or "sdwan"
    return {
        "record": record,
        "interfaces": interfaces,
        "tunnels": tunnels,
        "zones": zones,
    }


def _subnet_links(prepared: dict, selected: set[str], warnings: list) -> list[dict]:
    by_net: dict[str, list[tuple[str, dict, ipaddress.IPv4Interface]]] = defaultdict(
        list
    )
    for fw, prep in prepared.items():
        for iface in prep["interfaces"]:
            addrs = []
            if iface["ip"]:
                addrs.append(iface["ip"])
            addrs += [s["ip"] for s in iface["secondary"]]
            for text in addrs:
                addr = ipaddress.IPv4Interface(text)
                if addr.network.prefixlen >= 32:
                    continue
                by_net[str(addr.network)].append((fw, iface, addr))
    links = []
    for network, ends in sorted(by_net.items()):
        firewalls = {fw for fw, _, _ in ends}
        if len(firewalls) < 2 or not firewalls & selected:
            continue
        # One end per firewall (the first interface found on that network).
        per_fw: dict[str, tuple[dict, ipaddress.IPv4Interface]] = {}
        for fw, iface, addr in ends:
            per_fw.setdefault(fw, (iface, addr))
        names = sorted(per_fw, key=_natural_key)
        hosts = [per_fw[n][1].ip for n in names]
        if len(set(hosts)) < len(hosts):
            warnings.append(
                f"{' and '.join(names)} use the same address on {network}, "
                "so they are probably separate sites; no link drawn."
            )
            continue
        prefix = ipaddress.IPv4Network(network).prefixlen
        all_wan = all(per_fw[n][0]["role"] == "wan" for n in names)
        if prefix < P2P_MIN_PREFIX and not all_wan:
            warnings.append(
                f"{' and '.join(names)} share the subnet {network}. "
                "It may be the same range at separate sites, so no link is drawn."
            )
            continue
        links.append(
            {
                "kind": "subnet",
                "network": network,
                "ends": [_end(n, per_fw[n][0]["name"]) for n in names],
                "status": None,
            }
        )
    return links


def _ipsec_links(prepared: dict, selected: list[str]) -> tuple[list, list]:
    owners: dict[str, tuple[str, str]] = {}
    for fw, prep in prepared.items():
        for iface in prep["interfaces"]:
            texts = ([iface["ip"]] if iface["ip"] else []) + [
                s["ip"] for s in iface["secondary"]
            ]
            for text in texts:
                owners.setdefault(
                    str(ipaddress.IPv4Interface(text).ip), (fw, iface["name"])
                )
    links: dict[frozenset, dict] = {}
    stubs = []
    for fw in selected:
        prep = prepared.get(fw)
        if not prep:
            continue
        for tunnel in prep["tunnels"]:
            local = tunnel["interface"]
            if tunnel["dialup"]:
                stubs.append(
                    {
                        "kind": "ipsec",
                        "fw": fw,
                        "iface": local,
                        "name": tunnel["name"],
                        "label": "dial-up",
                        "dialup": True,
                    }
                )
                continue
            owner = owners.get(tunnel["remote_gw"] or "")
            if owner and owner[0] != fw:
                key = frozenset({(fw, local), owner})
                link = links.get(key)
                if link is None:
                    links[key] = {
                        "kind": "ipsec",
                        "name": tunnel["name"],
                        "ends": [_end(fw, local), _end(*owner)],
                        "status": None,
                    }
                elif tunnel["name"] not in link["name"].split(" / "):
                    link["name"] += f" / {tunnel['name']}"
                continue
            stubs.append(
                {
                    "kind": "ipsec",
                    "fw": fw,
                    "iface": local,
                    "name": tunnel["name"],
                    "label": tunnel["remote_gw"] or "remote gateway not set",
                    "dialup": False,
                }
            )
    return list(links.values()), stubs


def _vdom_links(fw: str, prep: dict) -> list[dict]:
    """FortiOS vdom-links come in pairs ``<name>0``/``<name>1`` (also npu links)."""
    pairs: dict[str, list[dict]] = defaultdict(list)
    for iface in prep["interfaces"]:
        is_link = iface["type"] == "vdom-link" or re.match(
            r"npu\d+_vlink[01]$", iface["name"]
        )
        if is_link and iface["name"][-1] in "01":
            pairs[iface["name"][:-1]].append(iface)
    links = []
    for base, members in sorted(pairs.items()):
        if len(members) != 2 or members[0]["vdom"] == members[1]["vdom"]:
            continue
        links.append(
            {
                "kind": "vdom-link",
                "name": base,
                "ends": [_end(fw, m["name"]) for m in members],
                "status": None,
            }
        )
    return links


def _stem(
    prep: dict, keep: set[str] | None, tunnel_names: set[str], vdom_names: list[str]
) -> list[dict]:
    """The firewall's VDOM bands with pills; ``keep`` limits a peer to linked ports."""
    interfaces = prep["interfaces"]
    by_name = {i["name"]: i for i in interfaces}
    member_of = {}
    for iface in interfaces:
        for m in iface["members"]:
            member_of[m] = iface["name"]
    children: dict[str, list[dict]] = defaultdict(list)
    top: list[dict] = []
    for iface in interfaces:
        if iface["type"] == "tunnel" and iface["name"] in tunnel_names:
            continue  # drawn as the tunnel line, not as a pill
        out = dict(iface)
        out["zone"] = prep["zones"].get(iface["name"])
        out["member_of"] = member_of.get(iface["name"])
        out["children"] = []
        if out["member_of"]:
            continue  # listed on its aggregate/redundant/switch pill instead
        parent = by_name.get(iface["parent"] or "")
        if (
            iface["type"] == "vlan"
            and parent is not None
            and parent["vdom"] == iface["vdom"]
        ):
            children[parent["name"]].append(out)
        else:
            top.append(out)
    for pill in top:
        kids = sorted(
            children.get(pill["name"], []), key=lambda c: _natural_key(c["name"])
        )
        pill["children"] = kids
    for pill in top + [c for kids in children.values() for c in kids]:
        pill["addressed"] = bool(pill["ip"] or pill["secondary"] or pill["v6"])
    for pill in top:
        pill["addressed"] = pill["addressed"] or any(
            c["addressed"] for c in pill["children"]
        )
    if keep is not None:
        top = [
            p
            for p in top
            if p["name"] in keep or any(c["name"] in keep for c in p["children"])
        ]
        for p in top:
            p["children"] = [c for c in p["children"] if c["name"] in keep]

    def order(p):
        if p["type"] == "loopback":
            rank = 3
        elif p["type"] == "vdom-link":
            rank = 2
        elif p["role"] == "wan":
            rank = 0
        else:
            rank = 1
        return (rank, _natural_key(p["name"]))

    names = list(vdom_names) or ["root"]
    for p in top:
        if p["vdom"] not in names:
            names.append(p["vdom"])
    return [
        {
            "name": v,
            "interfaces": sorted((p for p in top if p["vdom"] == v), key=order),
        }
        for v in names
    ]


def build_graph(
    adom: str,
    selected: list[dict],
    others: list[dict] | None = None,
    *,
    mode: str = "config",
    generated: str = "",
    warnings: list[str] | None = None,
) -> dict:
    """The diagram graph for *selected* firewalls, with one-hop peers from *others*."""
    warnings = list(warnings or [])
    records = {r["name"]: r for r in (others or []) if r.get("name")}
    records.update({r["name"]: r for r in selected if r.get("name")})
    order = list(dict.fromkeys(r["name"] for r in selected if r.get("name")))
    chosen = set(order)
    prepared = {name: _prepare(rec) for name, rec in records.items()}

    links = _subnet_links(prepared, chosen, warnings)
    ipsec, stubs = _ipsec_links(prepared, order)
    links += ipsec
    for fw in order:
        links += _vdom_links(fw, prepared[fw])
    for i, link in enumerate(links, start=1):
        link["id"] = f"L{i}"

    # One hop: a peer is any unselected firewall at the end of a link.
    peer_ports: dict[str, set[str]] = defaultdict(set)
    peer_of: dict[str, list[str]] = defaultdict(list)
    for link in links:
        fws = [e["fw"] for e in link["ends"]]
        for end in link["ends"]:
            if end["fw"] not in chosen:
                peer_ports[end["fw"]].add(end["iface"])
                for fw in fws:
                    if fw in chosen and end["fw"] not in peer_of[fw]:
                        peer_of[fw].append(end["fw"])

    # Drawing order: the user's order, each firewall followed by its new peers.
    placed: list[str] = []
    for fw in order:
        placed.append(fw)
        for peer in sorted(peer_of[fw], key=_natural_key):
            if peer not in placed:
                placed.append(peer)

    firewalls = []
    for name in placed:
        rec = records[name]
        prep = prepared[name]
        is_peer = name not in chosen
        tunnel_names = {t["name"] for t in prep["tunnels"]}
        vdoms = _stem(
            prep,
            peer_ports[name] if is_peer else None,
            tunnel_names,
            [_text(v) for v in rec.get("vdoms") or []],
        )
        pills = [p for v in vdoms for p in v["interfaces"]]
        addressed = sum(
            1 for p in pills for x in [p] + p["children"] if x["ip"] or x["secondary"]
        )
        mgmt = _text(rec.get("mgmt_vdom")) or "root"
        for v in vdoms:
            v["mgmt"] = v["name"] == mgmt and len(vdoms) > 1
        firewalls.append(
            {
                "id": name,
                "selected": not is_peer,
                "peer": is_peer,
                "model": _text(rec.get("model")),
                "version": _text(rec.get("version")),
                "ha": rec.get("ha") or {"mode": None, "members": []},
                "in_sync": rec.get("in_sync"),
                "mgmt_vdom": mgmt,
                "source": rec.get("source"),
                "error": rec.get("error"),
                "vdoms": vdoms,
                "counts": {
                    "interfaces": len(prep["interfaces"]),
                    "addressed": addressed,
                    "vlans": sum(1 for i in prep["interfaces"] if i["type"] == "vlan"),
                    "tunnels": len(prep["tunnels"]),
                },
                "collapse_vlans": addressed > COLLAPSE_VLANS_OVER,
            }
        )
        if rec.get("in_sync") is False:
            warnings.append(
                f"{name}: FortiManager's copy is out of sync, so the config shown "
                "may differ from the device."
            )

    # Selected firewalls with no path between them get a generic cloud.
    union = _Union()
    for fw in chosen:
        union.find(fw)
    for link in links:
        fws = [e["fw"] for e in link["ends"]]
        for other in fws[1:]:
            union.join(fws[0], other)
    groups: dict[str, list[str]] = defaultdict(list)
    for fw in order:
        groups[union.find(fw)].append(fw)
    heads = [members[0] for members in groups.values()]
    clouds = [
        {"between": [a, b], "label": "No shared link found"} for a, b in pairwise(heads)
    ]

    return {
        "adom": adom,
        "mode": mode,
        "generated": generated,
        "firewalls": firewalls,
        "links": links,
        "stubs": stubs,
        "clouds": clouds,
        "warnings": warnings,
    }


# ── Live link status ──────────────────────────────────────────────────────────

LIVE_STATES = ("ok", "partial", "offline", "unreachable")


def tunnel_states(rows: list | None) -> tuple[dict[str, str], dict[str, int]]:
    """FortiOS ``monitor/vpn/ipsec`` rows -> ({tunnel: "up"|"down"}, {parent: n}).

    A tunnel is up when any of its phase2 selectors (``proxyid``) is up. Dial-up
    servers have one child row per connected client, named ``<name>_0`` and so on,
    with ``parent`` set; those are counted under the parent instead.
    """
    states: dict[str, str] = {}
    children: dict[str, int] = defaultdict(int)
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        name = _text(row.get("name"))
        if not name:
            continue
        up = any(
            isinstance(p, dict) and _text(p.get("status")).lower() == "up"
            for p in row.get("proxyid") or []
        )
        parent = _text(row.get("parent"))
        if parent and parent != name:
            if up:
                children[parent] += 1
            continue
        states[name] = "up" if up or states.get(name) == "up" else "down"
    return states, dict(children)


def _pill_live(pill: dict, links: dict, parent_live: str | None) -> str | None:
    if pill.get("status") == "down":
        return "admin-down"
    row = links.get(pill["name"])
    if isinstance(row, dict) and isinstance(row.get("link"), bool):
        return "up" if row["link"] else "down"
    if pill["type"] == "loopback":
        return "up"
    if pill["type"] == "vlan" and parent_live in ("up", "down", "admin-down"):
        return "down" if parent_live == "admin-down" else parent_live
    members = [links.get(m) for m in pill.get("members") or []]
    known = [m["link"] for m in members if isinstance(m, dict) and "link" in m]
    if known:
        return "up" if any(known) else "down"
    return None


def apply_live(graph: dict, live: dict[str, dict]) -> dict:
    """Mark *graph* (from :func:`build_graph`) with live link state, in place.

    *live* maps a firewall name to ``{"state": one of LIVE_STATES, "links":
    {iface: {"link": bool}}, "tunnels": [monitor rows] or None}``. A firewall
    missing from *live*, offline or unreachable keeps its config view: its
    pills, links and stubs get ``live: None`` and its card says why.
    """
    graph["mode"] = "live"
    per_pill: dict[tuple[str, str], str | None] = {}
    tunnels: dict[str, dict[str, str]] = {}
    dialups: dict[str, dict[str, int]] = {}
    for fw in graph["firewalls"]:
        info = live.get(fw["id"]) or {"state": "unreachable"}
        state = info.get("state") if info.get("state") in LIVE_STATES else "unreachable"
        has_links = state in ("ok", "partial") and isinstance(info.get("links"), dict)
        fw["live"] = {"state": state}
        links = info.get("links") if has_links else {}
        for vdom in fw["vdoms"]:
            for pill in vdom["interfaces"]:
                pill["live"] = _pill_live(pill, links, None) if has_links else None
                per_pill[(fw["id"], pill["name"])] = pill["live"]
                for child in pill["children"]:
                    child["live"] = (
                        _pill_live(child, links, pill["live"]) if has_links else None
                    )
                    per_pill[(fw["id"], child["name"])] = child["live"]
        if state in ("ok", "partial") and info.get("tunnels") is not None:
            tunnels[fw["id"]], dialups[fw["id"]] = tunnel_states(info["tunnels"])

    for link in graph["links"]:
        if link["kind"] == "ipsec":
            seen = [
                tunnels[e["fw"]].get(n)
                for e in link["ends"]
                if e["fw"] in tunnels
                for n in link["name"].split(" / ")
            ]
            link["status"] = (
                "up" if "up" in seen else "down" if "down" in seen else None
            )
            continue
        ends = [per_pill.get((e["fw"], e["iface"])) for e in link["ends"]]
        if any(s in ("down", "admin-down") for s in ends):
            link["status"] = "down"
        elif ends and all(s == "up" for s in ends):
            link["status"] = "up"
        else:
            link["status"] = None

    for stub in graph["stubs"]:
        fw = stub["fw"]
        if fw not in tunnels:
            stub["status"] = None
            continue
        if stub.get("dialup"):
            count = dialups[fw].get(stub["name"], 0)
            stub["status"] = "up" if count else "idle"
            stub["clients"] = count
        else:
            stub["status"] = tunnels[fw].get(stub["name"])
    return graph
