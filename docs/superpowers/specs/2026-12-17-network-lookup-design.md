# Network Lookup (ported from web/4thealth) with a cache layer

Date: 2026-12-17. Status: approved in conversation, plan in
`docs/superpowers/plans/2026-12-17-network-lookup.md`.

## Intent

`web/4thealth` (reviewed `ccfadfc..7542cd5`) gained **Network Lookup**: enter one
IPv4 network (`x.x.x.x/x`) and see which firewall/VDOMs *own* it (an interface
subnet equals it), *route* to it, only *cover* it with a broader prefix, or have
more-specific entries inside it. Upstream queries every firewall live on every
search (2 FMG proxy calls per device, 20 workers) — slow on a large fleet.

The point of 4thealth-plus over 4thealth is cached reads. This port keeps upstream's
classification engine and UI and answers searches from the shared store by default,
with an explicit "Re-check live" escape hatch.

## Goals

- Network Lookup section on the Rule Review page (tab key `rule_hygiene`), same
  behaviour and wording rules as upstream (an interface subnet = owner; a route only
  proves reachability; never say "behind").
- Searches served from cached interface + route data in well under a second for any
  fleet size, with the age of the data shown.
- "Re-check live" runs upstream's live path for that one search.
- Port upstream's Config-Delta staging-lock fix as a separate commit.

## Non-goals / anti-goals

- No IPv6, no /0, no partial-prefix search (as upstream).
- A cached answer must never read as live, and "we could not ask" must never read as
  "no match" (stale, missing or failed data = **unknown**, listed in "checked N of M").
- No change to the engine's classification rules; no write path to any firewall.
- Not porting upstream's dep bumps or security-check workflow (already here: #188/#189).

## Constraints found in the repo

- Interfaces are already snapshotted: `snapshot_store` key `interfaces`
  (`get_device_interfaces_all_vdoms`, same `cmdb/system/interface?vdom=*` call and
  same vdom-tagged, (name,vdom)-deduped shape as upstream's `*_strict` helper). The
  collector only stores a key when FMG answered, so a stored blob is trustworthy.
- Routes cannot ride the snapshot batch: the batch covers the fleet once per
  `AUDIT_SNAPSHOT_WINDOW_DAYS` (7), routing tables change in seconds. Adding a route
  key to `snapshot_store` would also skew its per-device "oldest key" scheduling. So
  routes get their **own table and collector job**.
- `audit_data.device_data` falls back to a *swallowing* live getter for stale keys, so
  an FMG error could look like an empty config. The lookup therefore reads
  `snapshot_store` directly and treats missing/stale as unknown.
- Full-BGP firewalls can have very large routing tables. Stored routes are trimmed to
  the fields the engine reads and capped per device (see Risks).

## Approaches considered

1. **Cache only** with a data-age label. Simple; no way to get certainty in an incident.
2. **Cache by default + "Re-check live" button** (chosen). Fast common case, certainty
   on demand, live path is upstream code we port anyway.
3. Cache interfaces only, always query routes live. Keeps routes fresh but still pays
   one call per firewall, so most of the speed-up is lost.

## Design

**Flag:** `NETWORK_LOOKUP_CACHE` (default off, layer-flag convention via `_env_flag`).
Cache mode requires it **and** `AUDIT_SNAPSHOTS`; otherwise the route behaves exactly
like upstream (fully live). `live: true` in the request body forces live.

**Data**
- Interfaces: `snapshot_store.get_keys(adom, device, {"interfaces"})`; usable when
  younger than `snapshot_store.max_age_seconds()`.
- Routes: new `app/route_store.py`, table `device_routes(adom, device, collected_at,
  status, error, truncated, blob)` in the shared collector DB (same `_Conn` plumbing as
  `snapshot_store`). A failed refresh keeps the previous blob and records the error.
  Usable when younger than `NETWORK_ROUTES_MAX_AGE_MINUTES` (default 90).
- Device list and offline state: `inventory.devices(client, adom)` (`conn_status`
  present and != 1 → offline, not queried, as upstream).

**Collector job** `app/route_cache.py`: every `NETWORK_ROUTES_REFRESH_MINUTES`
(default 30) fetch `get_device_routes_strict` for every online non-`forti*` device with
`NETWORK_ROUTES_WORKERS` (default 4) workers; single-flight; deferred first run through
`boot_warmup` (priority 3); removes devices that left the inventory. Gated like the
other collector jobs (only runs in the collector / inline mode).

**Lookup data layer** `app/network_lookup_data.py` returns the per-device result list
that `network_lookup.build_report` already consumes (`device, interfaces, routes,
error, offline, ha`), from either `collect_live(adom, devices)` (upstream code,
20 workers) or `collect_cached(adom, devices)`. A device lacking usable interfaces or
routes gets `error="no recent cached <what>"` so the engine reports unknown/partial.

**Route** `POST /api/hygiene/adoms/<adom>/network/lookup`, body `{network, live?}`.
Response = upstream report plus `source` (`cache`|`live`), `data_as_of` (oldest
`collected_at` actually used) and per-device `as_of`. Same auth (`tab_required`,
`check_adom_access`) and error mapping as upstream.

**UI** (`network_lookup.js`, `hygiene.html`): upstream section plus a line "Data as of
6 min ago (cached)" and a **Re-check live** button that repeats the last search with
`live: true`. Live results show "Live".

**Config-Delta fix (separate commit):** FMG allows one staged preview at a time across
ADOMs. Change `_adom_preview_lock` to key on the FortiManager only (not the ADOM), so
interactive clicks and scheduled jobs of different ADOMs serialise; port upstream's
extra `install_preview` log lines and the `WARNING`→`WARN` level fix. Trade-off
(upstream's too): previews in different ADOMs no longer run in parallel.

## Risks / left to the builder

- **Route table size.** Measure with a full-table device in the lab; per-device cap
  default 50,000 routes, over it → `truncated=1`, device reported partial. Verify the
  cap value and compressed blob size before enabling in production.
- **Unconfirmed upstream constants:** `CONNECTED_ROUTE_TYPES`, `BLACKHOLE_INTERFACES`
  were never checked against real hardware. Check one real `monitor/router/ipv4`
  payload from the lab FMG and adjust.
- Refresh cadence/max-age defaults (30 / 90 min) are my call; routing churn on a given
  fleet may justify shorter.
- Production is systemd on one RHEL host: the staging lock file lives in the system
  temp dir, so web and collector share it only if neither unit sets `PrivateTmp`.
  Verify in the units; the Docker rig's two containers will not share it.
