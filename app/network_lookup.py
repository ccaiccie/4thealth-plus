"""Network Lookup — pure classification of interface/route data (no Flask, no FMG).

Given one IPv4 network and the interface + routing data of each firewall in an
ADOM, decide per firewall/VDOM whether the network is directly attached (an
interface subnet matches — the "owner"), routed (an exact non-connected route),
covered only by a broader prefix, or has more-specific entries inside it.

Wording rule: output never says a network is "behind" a firewall. A route only
proves a firewall can reach a network; only an interface subnet shows ownership.
"""

from __future__ import annotations

import ipaddress

# More-specific caps (see design doc). Exact and broader rows are never capped.
MAX_PER_DEVICE = 5
MAX_MORE_SPECIFIC_TOTAL = 200

# FortiOS monitor/router/ipv4 route ``type`` values for connected routes.
# Confirmed against a lab FortiWiFi-71G (FMG 7.6): connected routes are "connect".
CONNECTED_ROUTE_TYPES = frozenset({"connect", "connected"})

# Route egress interfaces / types that mean "discard", never reachability.
BLACKHOLE_INTERFACES = frozenset({"null", "blackhole", "null0"})
BLACKHOLE_ROUTE_TYPES = frozenset({"blackhole"})

_KIND_RANK = {"attached": 0, "routed": 1, "broader": 2, "more_specific": 3}
_NOTE_HA = "HA cluster — queried via the active unit"
_NOTE_PARTIAL = "partial data — one of the two queries failed"


# ── Parsing ───────────────────────────────────────────────────────────────────


def parse_network(raw) -> tuple[ipaddress.IPv4Network, list[str]]:
    """Parse the user's input into a normalised IPv4 network plus warnings."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Enter a network in x.x.x.x/x format.")
    text = raw.strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"{text!r} is not a valid network. Use x.x.x.x/x.") from None
    if net.version != 4:
        raise ValueError("Only IPv4 networks are supported.")
    if net.prefixlen == 0:
        raise ValueError("A /0 network matches everything — enter a more specific one.")
    warnings: list[str] = []
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=True)
        except ValueError:
            warnings.append(
                f"Host bits were set in {text}; searching the network {net} instead."
            )
    return net, warnings


def _parse_addr_mask(raw) -> ipaddress.IPv4Network | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        parts = text.split()
        if len(parts) == 2:
            net = ipaddress.IPv4Interface(f"{parts[0]}/{parts[1]}").network
        else:
            net = ipaddress.IPv4Interface(text).network
    except ValueError:
        return None
    return net


def parse_iface_ip(raw) -> ipaddress.IPv4Network | None:
    """``"a.b.c.d m.m.m.m"`` → network; None for empty/unparseable/unnumbered."""
    net = _parse_addr_mask(raw)
    if net is None or (
        net.network_address == ipaddress.IPv4Address(0) and net.prefixlen == 0
    ):
        return None
    return net


def parse_route_prefix(route: dict) -> ipaddress.IPv4Network | None:
    """Read a route's destination prefix from ``ip_mask`` / ``network`` / ``prefix``."""
    if not isinstance(route, dict):
        return None
    for key in ("ip_mask", "network", "prefix"):
        net = _parse_addr_mask(route.get(key))
        if net is not None:
            return net
    return None


# ── Per-device classification ─────────────────────────────────────────────────


def _is_blackhole(route: dict) -> bool:
    iface = str(route.get("interface") or route.get("dev") or "").strip().lower()
    rtype = str(route.get("type") or "").strip().lower()
    return iface in BLACKHOLE_INTERFACES or rtype in BLACKHOLE_ROUTE_TYPES


def _row(
    device,
    vdom,
    kind,
    prefix,
    source,
    interface="",
    gateway="",
    distance="",
    status="up",
):
    return {
        "device": device,
        "vdom": vdom,
        "kind": kind,
        "prefix": str(prefix),
        "source": source,
        "interface": interface,
        "gateway": gateway,
        "distance": distance,
        "status": status,
        "note": "",
    }


def classify_device(
    device: str,
    interfaces: list[dict],
    routes: list[dict],
    query: ipaddress.IPv4Network,
) -> dict:
    """Classify one firewall's interfaces and routes against ``query``.

    Returns ``{"rows", "default_route_only", "excluded_host_routes"}``.
    """
    # candidates: (vdom, prefix, owner?, row-kwargs)
    candidates: list[tuple[str, ipaddress.IPv4Network, bool, dict]] = []
    default_seen = False

    for iface in interfaces or []:
        if not isinstance(iface, dict):
            continue
        vdom = iface.get("vdom") or "root"
        name = iface.get("name", "")
        status = str(iface.get("status") or "up").lower()
        prefixes = [("interface", parse_iface_ip(iface.get("ip")))]
        for sec in iface.get("secondaryip") or []:
            if isinstance(sec, dict):
                prefixes.append(("secondary", parse_iface_ip(sec.get("ip"))))
        for source, net in prefixes:
            if net is not None:
                candidates.append(
                    (
                        vdom,
                        net,
                        True,
                        {"source": source, "interface": name, "status": status},
                    )
                )

    for route in routes or []:
        net = parse_route_prefix(route)
        if net is None:
            continue
        if net.prefixlen == 0:
            default_seen = True
            continue
        if _is_blackhole(route):
            continue
        vdom = route.get("vdom") or "root"
        rtype = str(route.get("type") or "").strip().lower()
        connected = rtype in CONNECTED_ROUTE_TYPES
        iface_name = (
            route.get("interface") or route.get("dev") or route.get("ifname") or ""
        )
        gateway = route.get("gateway") or route.get("nexthop") or ""
        if connected and gateway in ("0.0.0.0", "::"):
            gateway = ""
        candidates.append(
            (
                vdom,
                net,
                connected,
                {
                    "source": "connected route" if connected else (rtype or "route"),
                    "interface": iface_name,
                    "gateway": gateway,
                    "distance": route.get("distance", ""),
                    "status": "up",
                },
            )
        )

    excluded_host = 0
    per_vdom: dict[str, dict] = {}
    for vdom, net, owner, kw in candidates:
        bucket = per_vdom.setdefault(
            vdom, {"attached": {}, "routed": [], "broader": None, "more_specific": []}
        )
        if net == query:
            if owner:
                key = str(net)
                existing = bucket["attached"].get(key)
                # An interface row wins over a connected-route row for the same prefix;
                # among interfaces, an "up" row wins over a "down" one.
                if (
                    existing is None
                    or (
                        existing["source"] == "connected route"
                        and kw["source"] != "connected route"
                    )
                    or (
                        existing["status"] == "down"
                        and kw["status"] != "down"
                        and kw["source"] != "connected route"
                    )
                ):
                    bucket["attached"][key] = _row(device, vdom, "attached", net, **kw)
            else:
                bucket["routed"].append(_row(device, vdom, "routed", net, **kw))
        elif net.supernet_of(query):
            cur = bucket["broader"]
            if (
                cur is None
                or net.prefixlen > ipaddress.ip_network(cur["prefix"]).prefixlen
            ):
                bucket["broader"] = _row(device, vdom, "broader", net, **kw)
        elif query.supernet_of(net):
            if net.prefixlen == 32 and query.prefixlen != 32:
                excluded_host += 1
            else:
                bucket["more_specific"].append(
                    _row(device, vdom, "more_specific", net, **kw)
                )

    rows: list[dict] = []
    for vdom in sorted(per_vdom):
        b = per_vdom[vdom]
        if b["attached"]:
            rows.extend(b["attached"].values())
        elif b["routed"]:
            rows.extend(b["routed"])
        elif b["broader"]:
            rows.append(b["broader"])
        # An interface subnet and its connected route are the same fact; show the interface.
        iface_prefixes = {
            m["prefix"]
            for m in b["more_specific"]
            if m["source"] in ("interface", "secondary")
        }
        rows.extend(
            m
            for m in b["more_specific"]
            if not (m["source"] == "connected route" and m["prefix"] in iface_prefixes)
        )

    has_reach = any(r["kind"] in ("attached", "routed", "broader") for r in rows)
    return {
        "rows": rows,
        "default_route_only": default_seen and not has_reach,
        "excluded_host_routes": excluded_host,
    }


# ── Report ────────────────────────────────────────────────────────────────────


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _summary(query, rows, owners, checked, total, unknown_count, partial_count) -> str:
    owner_rows = [r for r in rows if r["kind"] == "attached"]
    routed_devs = sorted(
        {r["device"] for r in rows if r["kind"] == "routed"} - set(owners)
    )
    parts: list[str] = []
    # Never make an "in this ADOM" negative claim when some firewalls were not fully checked.
    unchecked = unknown_count + partial_count
    if unchecked:
        none_scope = f"None of the {_plural(checked, 'firewall')} checked has"
    else:
        none_scope = "No firewall in this ADOM has"
    if not owners and checked == 0:
        parts.append("No firewall could be checked")
    elif owners:
        labels = []
        for dev in owners:
            vdoms = sorted({r["vdom"] for r in owner_rows if r["device"] == dev})
            labels.append(f"{dev} (vdom {', '.join(vdoms)})")
        parts.append("Directly attached on " + ", ".join(labels))
        if routed_devs:
            parts.append(
                f"has a route (transit or remote) on {_plural(len(routed_devs), 'other firewall')}"
            )
    else:
        reach = [r for r in rows if r["kind"] in ("routed", "broader")]
        if reach:
            parts.append(
                f"{none_scope} this network on an interface. It is only reachable via routes"
            )
            best = max(ipaddress.ip_network(r["prefix"]).prefixlen for r in reach)
            holders = sorted(
                {
                    r["device"]
                    for r in reach
                    if ipaddress.ip_network(r["prefix"]).prefixlen == best
                }
            )
            shown = ", ".join(holders[:5]) + (
                f" +{len(holders) - 5} more" if len(holders) > 5 else ""
            )
            parts.append(f"longest-prefix route (/{best}) held by {shown}")
        else:
            inside = [r for r in rows if r["kind"] == "more_specific"]
            if inside:
                devs = {r["device"] for r in inside}
                parts.append(
                    f"{none_scope} this exact network on an interface or in a route, "
                    f"but {_plural(len(devs), 'firewall')} "
                    f"{'has' if len(devs) == 1 else 'have'} more specific networks inside it"
                )
            else:
                parts.append(f"{none_scope} this network on an interface or in a route")
    tail = f"checked {checked} of {total} firewalls"
    if unknown_count:
        tail += f", {unknown_count} unknown"
    if partial_count:
        tail += f", {partial_count} partial"
    return "; ".join(parts) + " — " + tail + "."


def build_report(query, device_results: list[dict], warnings: list[str]) -> dict:
    """Combine every firewall's data into the lookup report."""
    rows: list[dict] = []
    unknown: list[dict] = []
    partial: list[dict] = []
    default_only = 0
    excluded_host = 0
    ms_hidden_per_device = 0

    for dr in device_results:
        name = dr["device"]
        ifaces, routes = dr.get("interfaces"), dr.get("routes")
        if dr.get("offline"):
            unknown.append({"device": name, "reason": "offline in FortiManager"})
            continue
        if ifaces is None and routes is None:
            unknown.append(
                {"device": name, "reason": dr.get("error") or "query failed"}
            )
            continue
        if ifaces is None or routes is None:
            partial.append(
                {
                    "device": name,
                    "error": dr.get("error") or "one of two queries failed",
                }
            )
        res = classify_device(name, ifaces or [], routes or [], query)
        excluded_host += res["excluded_host_routes"]
        if res["default_route_only"]:
            default_only += 1
        dev_rows = res["rows"]
        notes = []
        if dr.get("ha"):
            notes.append(_NOTE_HA)
        if ifaces is None or routes is None:
            notes.append(_NOTE_PARTIAL)
        if notes:
            for r in dev_rows:
                r["note"] = "; ".join(notes)
        main = [r for r in dev_rows if r["kind"] != "more_specific"]
        ms = sorted(
            (r for r in dev_rows if r["kind"] == "more_specific"),
            key=lambda r: (ipaddress.ip_network(r["prefix"]).prefixlen, r["prefix"]),
        )
        rows.extend(main)
        rows.extend(ms[:MAX_PER_DEVICE])
        # keep count of what the per-device cap removed
        ms_hidden_per_device += max(0, len(ms) - MAX_PER_DEVICE)

    total_ms_all = (
        sum(1 for r in rows if r["kind"] == "more_specific") + ms_hidden_per_device
    )
    ms_rows = sorted(
        (r for r in rows if r["kind"] == "more_specific"),
        key=lambda r: (
            ipaddress.ip_network(r["prefix"]).prefixlen,
            r["device"],
            r["prefix"],
        ),
    )
    keep = ms_rows[:MAX_MORE_SPECIFIC_TOTAL]
    keep_ids = {id(r) for r in keep}
    rows = [r for r in rows if r["kind"] != "more_specific" or id(r) in keep_ids]
    rows.sort(
        key=lambda r: (
            _KIND_RANK[r["kind"]],
            r["device"].lower(),
            r["vdom"],
            ipaddress.ip_network(r["prefix"]).prefixlen,
        )
    )

    total = len(device_results)
    checked = total - len(unknown) - len(partial)
    owners = sorted({r["device"] for r in rows if r["kind"] == "attached"})
    return {
        "query": str(query),
        "summary": _summary(
            query, rows, owners, checked, total, len(unknown), len(partial)
        ),
        "results": rows,
        "warnings": list(warnings),
        "checked": checked,
        "total_devices": total,
        "unknown_devices": unknown,
        "partial_devices": partial,
        "owner_devices": owners,
        "default_route_only_count": default_only,
        "more_specific_counts": {
            "shown": len(keep),
            "hidden": total_ms_all - len(keep),
            "excluded_host_routes": excluded_host,
        },
    }
