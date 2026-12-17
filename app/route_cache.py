"""Collector-owned IPv4 routing table refresh for Network Lookup.

Every ``NETWORK_ROUTES_REFRESH_MINUTES`` (default 30) one strict routing-table
read per online firewall, written to ``app.route_store``. Routing tables change in
seconds, so they are NOT part of the weekly device-snapshot batch. Interfaces,
which rarely change, are read from those snapshots (``app.snapshot_store``).

A device FortiManager reports offline is not queried (its previous table is kept
and ages out), a failed read keeps the previous table and records the error, and a
table over ``NETWORK_ROUTES_MAX_ROUTES`` entries is stored cut off and flagged
``truncated`` so the lookup reports that device as partial rather than complete.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app import boot_warmup, inventory, route_store
from app.config import Config

logger = logging.getLogger(__name__)

_running = threading.Lock()


def _make_client():
    from app.fmg_helpers import make_client

    return make_client()


def _make_scheduler():
    from apscheduler.schedulers.background import BackgroundScheduler

    return BackgroundScheduler()


def enabled() -> bool:
    """The route cache needs the interface snapshots too, so both layer flags."""
    return bool(Config.NETWORK_LOOKUP_CACHE and Config.AUDIT_SNAPSHOTS)


def is_online(device: dict) -> bool:
    """Only a device FMG explicitly reports as not connected is skipped (as the
    live lookup does); a record without ``conn_status`` is queried."""
    if "conn_status" not in device:
        return True
    try:
        return int(device.get("conn_status")) == 1
    except (TypeError, ValueError):
        return False


def _fleet_checked(client) -> tuple[dict[str, list[dict]], set[str]]:
    """``(adom -> named device records, ADOMs whose device list failed)``."""
    fleet: dict[str, list[dict]] = {}
    failed: set[str] = set()
    for adom in inventory.adoms(client) or []:
        name = adom.get("name", "") if isinstance(adom, dict) else ""
        if not name or name.lower().startswith("forti"):
            continue
        try:
            devices = inventory.devices(client, name) or []
        except Exception as exc:
            logger.warning("route_cache: device list for %s failed: %s", name, exc)
            failed.add(name)
            continue
        by_name = {
            d["name"]: d for d in devices if isinstance(d, dict) and d.get("name")
        }
        fleet[name] = [by_name[n] for n in sorted(by_name)]
    return fleet, failed


def capture_device(client, adom: str, device: str) -> str:
    """Fetch and store one device's routing table; returns ``ok``, ``truncated``
    or ``failed``. Never raises for an FMG/device error."""
    try:
        raw = client.get_device_routes_strict(adom, device)
    except Exception as exc:
        route_store.mark_failed(adom, device, f"{type(exc).__name__}: {exc}")
        return "failed"
    limit = int(Config.NETWORK_ROUTES_MAX_ROUTES)
    truncated = len(raw) > limit
    kept = [route_store.trim_route(r) for r in raw[:limit] if isinstance(r, dict)]
    route_store.put_routes(adom, device, kept, truncated=truncated)
    return "truncated" if truncated else "ok"


def _refresh(client) -> dict:
    started = time.monotonic()
    fleet, failed_adoms = _fleet_checked(client)
    for adom, devices in fleet.items():
        route_store.delete_missing_devices(adom, {d["name"] for d in devices})
    # an ADOM whose listing failed is unknown, not gone: keep its routes
    route_store.delete_missing_adoms(set(fleet) | failed_adoms)

    todo: list[tuple[str, str]] = []
    offline = 0
    for adom, devices in fleet.items():
        for dev in devices:
            if is_online(dev):
                todo.append((adom, dev["name"]))
            else:
                offline += 1

    def _one(item: tuple[str, str]) -> str:
        adom, name = item
        try:
            return capture_device(client, adom, name)
        except Exception as exc:  # a store error must not stop the cycle
            logger.warning("route_cache: %s/%s failed: %s", adom, name, exc)
            return "failed"

    workers = max(1, int(Config.NETWORK_ROUTES_WORKERS or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = list(pool.map(_one, todo))
    return {
        "devices": len(todo),
        "ok": outcomes.count("ok"),
        "truncated": outcomes.count("truncated"),
        "failed": outcomes.count("failed"),
        "offline_skipped": offline,
        "seconds": round(time.monotonic() - started, 2),
    }


def refresh(client=None) -> dict:
    """Refresh every online firewall's routing table. Single-flight: a concurrent
    call returns ``{"skipped": True}``."""
    if not _running.acquire(blocking=False):
        return {"skipped": True}
    try:
        if client is not None:
            result = _refresh(client)
        else:
            with _make_client() as live:
                result = _refresh(live)
        logger.info("route_cache: %s", result)
        return result
    finally:
        _running.release()


def _run(app=None) -> None:
    try:
        refresh()
    except Exception:
        logger.exception("route_cache: refresh failed")


def init_scheduler(app) -> bool:
    """Register the refresh job (collector only, ``NETWORK_LOOKUP_CACHE`` and
    ``AUDIT_SNAPSHOTS`` on)."""
    if not enabled():
        return False
    scheduler = _make_scheduler()
    scheduler.add_job(
        func=_run,
        args=[app],
        trigger="interval",
        minutes=max(1, int(Config.NETWORK_ROUTES_REFRESH_MINUTES)),
        id="network_routes",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    boot_warmup.defer("route_cache", lambda: _run(app), 3)
    return True
