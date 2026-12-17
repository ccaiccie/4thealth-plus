"""Per-firewall data for Network Lookup: live from FortiManager, or from the cache.

Both collectors return the per-device dicts that ``network_lookup.build_report``
consumes (``device, interfaces, routes, error, offline, ha``), so the report is
identical whichever source answered.

*Cached* reads interfaces from the device snapshots (``app.snapshot_store``) and
routing tables from ``app.route_store`` and makes **no FortiManager call**. It
reads the stores directly rather than through ``app.audit_data``, whose fallback
for a stale key is a live read that swallows errors: here a missing, stale or
unreadable value is reported as unknown ("we could not ask"), never as an empty
config that would read as "no match". The user can re-check live.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import NamedTuple

from app import route_cache, route_store, snapshot_store

logger = logging.getLogger(__name__)

LIVE_WORKERS = 20

cache_enabled = route_cache.enabled


class Collected(NamedTuple):
    results: list[dict]  # input to network_lookup.build_report
    as_of: str | None  # oldest collected_at actually used (live: now)
    device_as_of: dict[str, str]  # device -> oldest collected_at used for it
    warnings: list[str]  # extra report warnings (e.g. truncated route tables)


def _make_client():
    from app.fmg_helpers import make_client

    return make_client()


def _name(device) -> str:
    return device.get("name", "") if isinstance(device, dict) else str(device)


def _record(device) -> dict:
    return device if isinstance(device, dict) else {}


def _skeleton(device) -> dict:
    record = _record(device)
    return {
        "device": _name(device),
        "interfaces": None,
        "routes": None,
        "error": None,
        "offline": False,
        "ha": bool(record.get("ha_slave")),
    }


def _mark_offline(result: dict, device) -> bool:
    """Only a device FMG explicitly reports as not connected is skipped."""
    if not route_cache.is_online(_record(device)):
        result["offline"] = True
        return True
    return False


# ── Live ──────────────────────────────────────────────────────────────────────


def _query_live(adom: str, device) -> dict:
    result = _skeleton(device)
    if _mark_offline(result, device):
        return result
    name = result["device"]
    errors = []
    try:
        with _make_client() as client:
            try:
                result["interfaces"] = client.get_device_interfaces_strict(adom, name)
            except Exception as exc:
                errors.append(f"interfaces: {exc}")
            try:
                result["routes"] = client.get_device_routes_strict(adom, name)
            except Exception as exc:
                errors.append(f"routes: {exc}")
    except Exception as exc:
        errors.append(str(exc))
    if errors:
        result["error"] = "; ".join(errors)
    return result


def collect_live(adom: str, devices: list) -> Collected:
    """Query every firewall now (interfaces + routing table, all VDOMs)."""
    named = [d for d in devices if _name(d)]
    started = datetime.now(UTC).isoformat()
    with ThreadPoolExecutor(max_workers=LIVE_WORKERS) as pool:
        results = list(pool.map(lambda d: _query_live(adom, d), named))
    return Collected(results, started, {}, [])


# ── Cached ────────────────────────────────────────────────────────────────────


def _usable(row: dict | None, limit: float) -> bool:
    return (
        row is not None
        and row["age_seconds"] is not None
        and row["age_seconds"] <= limit
    )


def relevant_routes(routes: list[dict], query) -> list[dict]:
    """Drop routes that cannot change the answer for *query*.

    ``network_lookup.classify_device`` only reacts to a default route (``/0``) or a
    route that equals, contains or lies inside the searched network, and ignores every
    other prefix. Parsing every prefix of every firewall on every search dominated the
    cached lookup, so the collector stores the parsed prefix (``_n``/``_l``) and this
    keeps just the overlapping entries, by integer comparison. A route without a
    stored prefix (older rows, unparseable) is kept and left to the engine.
    """
    qn, ql = int(query.network_address), query.prefixlen
    kept = []
    for route in routes:
        n, length = route.get("_n"), route.get("_l")
        if n is None or length is None:
            kept.append(route)
            continue
        shared = min(length, ql)
        if shared == 0 or (n >> (32 - shared)) == (qn >> (32 - shared)):
            kept.append(route)
    return kept


def collect_cached(adom: str, devices: list, query=None) -> Collected:
    """Answer from the stores. Never calls FortiManager and never raises for a
    store problem: affected devices are reported as unknown. With *query* given,
    each routing table is reduced to the entries that can matter for it (the report
    is identical to the unfiltered one)."""
    named = [d for d in devices if _name(d)]
    try:
        routes_by_device = route_store.get_adom(adom)
    except route_store.RouteStoreError as exc:
        logger.warning("network_lookup: route store unreadable: %s", exc)
        routes_by_device = {}
    iface_limit = snapshot_store.max_age_seconds()
    route_limit = route_store.max_age_seconds()

    results: list[dict] = []
    device_as_of: dict[str, str] = {}
    warnings: list[str] = []
    for device in named:
        result = _skeleton(device)
        results.append(result)
        if _mark_offline(result, device):
            continue
        name = result["device"]
        used: list[str] = []
        missing: list[str] = []

        try:
            iface_row = snapshot_store.get_keys(adom, name, {"interfaces"}).get(
                "interfaces"
            )
        except snapshot_store.SnapshotStoreError as exc:
            logger.warning("network_lookup: snapshot store unreadable: %s", exc)
            iface_row = None
        if _usable(iface_row, iface_limit):
            result["interfaces"] = iface_row["value"]
            used.append(iface_row["collected_at"])
        else:
            missing.append("interfaces")

        route_row = routes_by_device.get(name)
        if _usable(route_row, route_limit):
            result["routes"] = (
                relevant_routes(route_row["value"], query)
                if query is not None
                else route_row["value"]
            )
            used.append(route_row["collected_at"])
            if route_row["truncated"]:
                warnings.append(
                    f"{name}: routing table was cut at the cache size limit — "
                    "results for this firewall may be incomplete (use Re-check live)."
                )
        else:
            missing.append("routes")

        if missing:
            result["error"] = "no recent cached " + " or ".join(missing)
        if used:
            device_as_of[name] = min(used)

    as_of = min(device_as_of.values()) if device_as_of else None
    return Collected(results, as_of, device_as_of, warnings)
