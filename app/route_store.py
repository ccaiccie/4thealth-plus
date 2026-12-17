"""Per-device IPv4 routing tables for Network Lookup, in the shared collector database.

Written only by the collector (``app.route_cache``); web workers read them through
``app.network_lookup_data``. One row per (ADOM, device). Routing tables change in
seconds, so they are refreshed on their own short cycle rather than riding the
weekly device-snapshot batch (``app.snapshot_store``), and a separate table keeps
them out of that store's per-device capture scheduling.

A failed refresh keeps the previous blob and only records the error, so "we could
not ask" never replaces a real answer. A row with a blob has actually been returned
by FortiManager (an empty routing table included).
"""

from __future__ import annotations

import json
import zlib
from datetime import UTC, datetime

from app.config import Config
from app.inventory_store import InventoryStoreError, _age, _Conn

RouteStoreError = InventoryStoreError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_routes (
    adom TEXT NOT NULL, device TEXT NOT NULL, collected_at TEXT,
    status TEXT NOT NULL, error TEXT, truncated INTEGER NOT NULL DEFAULT 0,
    blob BLOB, PRIMARY KEY (adom, device));
"""
_SCHEMA_ID = "route_store"

# Exactly the route fields app.network_lookup reads. A full-BGP firewall carries
# very large tables, so everything else (metrics, uptime, AS paths, ...) is dropped.
ROUTE_FIELDS = (
    "ip_mask",
    "network",
    "prefix",
    "vdom",
    "type",
    "interface",
    "dev",
    "ifname",
    "gateway",
    "nexthop",
    "distance",
)


def _conn(write: bool = False) -> _Conn:
    return _Conn(write=write, schema=_SCHEMA, schema_id=_SCHEMA_ID)


def _now() -> datetime:
    return datetime.now(UTC)


def _pack(obj) -> bytes:
    return zlib.compress(
        json.dumps(obj, separators=(",", ":"), sort_keys=True).encode(), 6
    )


def max_age_seconds() -> float:
    """Age beyond which cached routes are not trusted (reader reports unknown)."""
    return float(Config.NETWORK_ROUTES_MAX_AGE_MINUTES) * 60.0


def trim_route(route: dict) -> dict:
    """Keep only the fields the classifier reads, plus the parsed prefix.

    ``_n`` (network address as an int) and ``_l`` (prefix length) are parsed once
    here, by the collector, so a search can skip every route that cannot match
    without parsing each prefix again (see ``network_lookup_data.relevant_routes``).
    They are absent when the prefix is unparseable.
    """
    from app import network_lookup

    out = {k: route[k] for k in ROUTE_FIELDS if k in route}
    net = network_lookup.parse_route_prefix(route)
    if net is not None:
        out["_n"] = int(net.network_address)
        out["_l"] = net.prefixlen
    return out


def put_routes(
    adom: str, device: str, routes: list[dict], truncated: bool = False
) -> None:
    """Store a freshly fetched routing table (already trimmed by the caller)."""
    with _conn(write=True) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO device_routes (adom, device, collected_at, status, error, "
            "truncated, blob) VALUES (?,?,?,'ok',NULL,?,?) "
            "ON CONFLICT(adom, device) DO UPDATE SET collected_at=excluded.collected_at, "
            "status='ok', error=NULL, truncated=excluded.truncated, blob=excluded.blob",
            (adom, device, _now().isoformat(), int(truncated), _pack(routes)),
        )
        conn.commit()


def mark_failed(adom: str, device: str, error: str) -> None:
    """Record a failed refresh; any previous blob and its ``collected_at`` stay."""
    with _conn(write=True) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO device_routes (adom, device, status, error) "
            "VALUES (?,?,'unreachable',?) ON CONFLICT(adom, device) DO UPDATE SET "
            "status='unreachable', error=excluded.error",
            (adom, device, error[:500]),
        )
        conn.commit()


def get_adom(adom: str) -> dict[str, dict]:
    """``{device: {value, collected_at, age_seconds, truncated, status, error}}``
    for every device of *adom* that has a stored routing table."""
    with _conn() as conn:
        rows = conn.execute(
            "SELECT device, collected_at, status, error, truncated, blob "
            "FROM device_routes WHERE adom=? AND blob IS NOT NULL",
            (adom,),
        ).fetchall()
    return {
        r[0]: {
            "value": json.loads(zlib.decompress(r[5])),
            "collected_at": r[1],
            "age_seconds": _age(r[1]),
            "status": r[2],
            "error": r[3],
            "truncated": bool(r[4]),
        }
        for r in rows
    }


def delete_missing_devices(adom: str, keep: set[str]) -> int:
    """Drop devices of *adom* that left the inventory. Returns how many."""
    with _conn(write=True) as conn:
        have = {
            r[0]
            for r in conn.execute(
                "SELECT device FROM device_routes WHERE adom=?", (adom,)
            )
        }
        gone = have - set(keep)
        conn.execute("BEGIN IMMEDIATE")
        for device in gone:
            conn.execute(
                "DELETE FROM device_routes WHERE adom=? AND device=?", (adom, device)
            )
        conn.commit()
    return len(gone)


def delete_missing_adoms(keep: set[str]) -> None:
    with _conn(write=True) as conn:
        known = {r[0] for r in conn.execute("SELECT DISTINCT adom FROM device_routes")}
        conn.execute("BEGIN IMMEDIATE")
        for adom in known - set(keep):
            conn.execute("DELETE FROM device_routes WHERE adom=?", (adom,))
        conn.commit()
