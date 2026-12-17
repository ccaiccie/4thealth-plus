"""Read-only probe of the data Network Lookup depends on, against a (lab) FortiManager.

Answers the two open questions in docs/superpowers/specs/2026-12-17-network-lookup-
design.md: which route ``type`` values and egress markers a real
``monitor/router/ipv4`` payload uses (``CONNECTED_ROUTE_TYPES`` /
``BLACKHOLE_INTERFACES`` in ``app/network_lookup.py`` were never checked against real
hardware), and how big routing tables are when stored. Only ``get`` calls through the
FMG proxy; nothing is staged, installed or written. The report holds counts, sizes,
timings, field and type names, never ADOM or device names -- but read it before
committing anything derived from it (the repo is public).

    uv run python scripts/probe_network_lookup_data.py [--devices 5]

Uses the app's FMG settings (.env: FMG_PRIMARY_HOST, FMG_API_TOKEN).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _scrub_ip_mask(value: str) -> str:
    """Keep only the prefix length of a route/interface address."""
    return (
        "/" + value.rsplit("/", 1)[-1]
        if isinstance(value, str) and "/" in value
        else "?"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--devices", type=int, default=5, help="online firewalls to sample"
    )
    args = parser.parse_args()

    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    from app import network_lookup, route_store
    from app.fmg_helpers import make_client

    types: Counter = Counter()
    ifaces_seen: Counter = Counter()
    keys: Counter = Counter()
    per_device = []
    with make_client() as client:
        adoms = [
            a["name"]
            for a in client.get_adoms()
            if not a.get("name", "").lower().startswith("forti")
        ]
        sampled = 0
        for adom in adoms:
            for dev in client.get_devices(adom) or []:
                if sampled >= args.devices:
                    break
                if int(dev.get("conn_status", 1) or 0) != 1:
                    continue
                name = dev["name"]
                row = {"idx": sampled + 1, "ha": bool(dev.get("ha_slave"))}
                try:
                    t0 = time.monotonic()
                    routes = client.get_device_routes_strict(adom, name)
                    row["routes_secs"] = round(time.monotonic() - t0, 2)
                    t0 = time.monotonic()
                    ifaces = client.get_device_interfaces_strict(adom, name)
                    row["interfaces_secs"] = round(time.monotonic() - t0, 2)
                except Exception as exc:
                    row["error"] = type(exc).__name__
                    per_device.append(row)
                    sampled += 1
                    continue
                for r in routes:
                    types[str(r.get("type"))] += 1
                    keys.update(r.keys())
                    egress = str(
                        r.get("interface") or r.get("dev") or r.get("ifname") or ""
                    )
                    if egress and egress.lower() in network_lookup.BLACKHOLE_INTERFACES:
                        ifaces_seen["<blackhole-like egress>"] += 1
                trimmed = [route_store.trim_route(r) for r in routes]
                raw = json.dumps(routes, separators=(",", ":")).encode()
                packed = zlib.compress(
                    json.dumps(trimmed, separators=(",", ":"), sort_keys=True).encode(),
                    6,
                )
                row.update(
                    routes=len(routes),
                    interfaces=len(ifaces),
                    raw_bytes=len(raw),
                    stored_bytes=len(packed),
                    vdoms=len({r.get("vdom") for r in routes}),
                    connected_like=sum(
                        1
                        for r in routes
                        if str(r.get("type", "")).lower()
                        in network_lookup.CONNECTED_ROUTE_TYPES
                    ),
                    prefix_lens=dict(
                        Counter(
                            _scrub_ip_mask(str(r.get("ip_mask", ""))) for r in routes
                        ).most_common(4)
                    ),
                    null_egress=sum(
                        1
                        for r in routes
                        if str(r.get("interface") or r.get("dev") or "").strip().lower()
                        in network_lookup.BLACKHOLE_INTERFACES
                    ),
                    unparseable=sum(
                        1
                        for r in routes
                        if network_lookup.parse_route_prefix(r) is None
                    ),
                    iface_unparseable_ip=sum(
                        1
                        for i in ifaces
                        if i.get("ip")
                        and network_lookup.parse_iface_ip(i.get("ip")) is None
                        and str(i.get("ip")).split()[0] != "0.0.0.0"
                    ),
                )
                per_device.append(row)
                sampled += 1
            if sampled >= args.devices:
                break

    print(
        json.dumps(
            {
                "devices_sampled": len(per_device),
                "route_types_seen": dict(types),
                "route_keys_seen": dict(keys),
                "configured_connected_types": sorted(
                    network_lookup.CONNECTED_ROUTE_TYPES
                ),
                "configured_blackhole_interfaces": sorted(
                    network_lookup.BLACKHOLE_INTERFACES
                ),
                "per_device": per_device,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
