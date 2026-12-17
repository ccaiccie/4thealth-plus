"""Size and speed check for the Network Lookup cache, no FortiManager needed.

Builds a synthetic fleet (default 1,000 firewalls in one ADOM, 500 routes each, plus a
few full-table devices) and pushes it through the real collector path
(``app.route_cache.capture_device``) into a throwaway SQLite database, with matching
interface snapshots. Then it runs the cached lookup (``collect_cached`` +
``build_report``) repeatedly and reports database size, per-device blob sizes, write
time, lookup latency percentiles and how many devices ended up truncated.

    uv run python scripts/verify_network_routes_load.py [--devices 1000] [--routes 500] \\
        [--big 3 --big-routes 120000] [--db PATH]

Run it once on the production host to size ``NETWORK_ROUTES_MAX_ROUTES`` before turning
``NETWORK_LOOKUP_CACHE`` on. Exit status 0 only if every lookup succeeded.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECRET_KEY", "verify-network-routes-load")


def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))] if ordered else 0.0


def _routes(device_idx: int, count: int) -> list[dict]:
    """Realistic-looking entries (with the extra fields a device returns)."""
    out = []
    for i in range(count):
        a, b = divmod(i, 250)
        out.append(
            {
                "ip_mask": f"{10 + device_idx % 100}.{a % 256}.{b}.0/24",
                "type": "bgp" if i % 3 else "static",
                "interface": f"port{1 + i % 4}",
                "gateway": f"192.0.{device_idx % 250}.{1 + i % 250}",
                "distance": 20,
                "metric": 0,
                "priority": 1,
                "vdom": "root",
                "uptime": "12d03h",
                "as_path": "65001 65002 65003",
            }
        )
    out.append(
        {
            "ip_mask": "0.0.0.0/0",
            "type": "static",
            "interface": "wan1",
            "gateway": "192.0.2.1",
            "distance": 10,
            "vdom": "root",
        }
    )
    return out


class _Fake:
    def __init__(self, tables):
        self.tables = tables

    def get_device_routes_strict(self, adom, device):
        return self.tables[device]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--devices", type=int, default=1000)
    ap.add_argument("--routes", type=int, default=500)
    ap.add_argument("--big", type=int, default=3, help="full-table devices")
    ap.add_argument("--big-routes", type=int, default=120000)
    ap.add_argument("--runs", type=int, default=7)
    ap.add_argument("--db", default=None)
    args = ap.parse_args()

    db = args.db or str(Path(tempfile.mkdtemp(prefix="nw-routes-")) / "collector.db")
    os.environ["COLLECTOR_DB_PATH"] = db

    from app import (
        network_lookup,
        network_lookup_data,
        route_cache,
        route_store,
        snapshot_store,
    )
    from app.config import Config

    adom = "Synth"
    names = [f"fw-{i:04d}" for i in range(args.devices)]
    big = set(names[: args.big])
    tables = {
        n: _routes(i, args.big_routes if n in big else args.routes)
        for i, n in enumerate(names)
    }
    devices = [{"name": n, "conn_status": 1} for n in names]

    for i, n in enumerate(names):
        snapshot_store.put_keys(
            adom,
            n,
            {
                "interfaces": [
                    {
                        "name": "port1",
                        "vdom": "root",
                        "status": "up",
                        "ip": f"172.16.{i % 250}.1 255.255.255.0",
                    }
                ]
            },
        )

    client = _Fake(tables)
    t0 = time.monotonic()
    outcomes = [route_cache.capture_device(client, adom, n) for n in names]
    write_secs = time.monotonic() - t0

    sizes = {}
    with route_store._conn() as conn:
        for dev, size in conn.execute(
            "SELECT device, LENGTH(blob) FROM device_routes WHERE adom=?", (adom,)
        ):
            sizes[dev] = size
    normal = [s for d, s in sizes.items() if d not in big]
    query = network_lookup.parse_network("10.20.30.0/24")[0]
    timings, errors = [], 0
    for _ in range(args.runs):
        t0 = time.monotonic()
        try:
            collected = network_lookup_data.collect_cached(adom, devices, query)
            report = network_lookup.build_report(
                query, collected.results, collected.warnings
            )
            assert report["total_devices"] == args.devices
        except Exception as exc:
            errors += 1
            print("lookup failed:", exc, file=sys.stderr)
            continue
        timings.append(time.monotonic() - t0)

    out = {
        "devices": args.devices,
        "routes_per_device": args.routes,
        "full_table_devices": args.big,
        "full_table_routes": args.big_routes,
        "max_routes_setting": Config.NETWORK_ROUTES_MAX_ROUTES,
        "capture": {
            "seconds": round(write_secs, 2),
            "ok": outcomes.count("ok"),
            "truncated": outcomes.count("truncated"),
            "failed": outcomes.count("failed"),
        },
        "db_file_mb": round(os.path.getsize(db) / 1e6, 1),
        "blob_kb": {
            "normal_median": round(_percentile(normal, 0.5) / 1e3, 1),
            "normal_max": round(max(normal, default=0) / 1e3, 1),
            "full_table_max": round(
                max((sizes[d] for d in big if d in sizes), default=0) / 1e3, 1
            ),
        },
        "lookup_seconds": {
            "runs": len(timings),
            "p50": round(_percentile(timings, 0.5), 2),
            "max": round(max(timings, default=0), 2),
        },
        "errors": errors,
        "db": db,
    }
    print(json.dumps(out, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
