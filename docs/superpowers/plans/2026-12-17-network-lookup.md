# Network Lookup + cache layer — implementation plan

Spec: `docs/superpowers/specs/2026-12-17-network-lookup-design.md`.
Upstream: `UP=~/code/github/web/4thealth` (commits `e5ab8b9`, `3c4e1c6`, `56966ec`, `bb49523`, `29ce265`, `7542cd5`).
Branch: `feature/network-lookup` off `develop`. Run `uv run ruff check` + `uv run ruff format --check` on every
ported file (this repo's lint is stricter: import sorting, `RUF100`, `DTZ003` → use
`datetime.now(UTC)`). After `uv run`, `git checkout uv.lock`. TDD: write the test, see it fail, then implement.
Commit after each task. Commits end with the Co-Authored-By line from the session's attribution rule.

## Task 1 — Port the pure engine
- Copy `$UP/app/network_lookup.py` → `app/network_lookup.py`, `$UP/tests/test_network_lookup.py` → `tests/`.
- Run tests; fix only lint/import-style issues. Do **not** change classification logic.
- Commit: `feat: add pure Network Lookup classification module (ported from web/4thealth)`.

## Task 2 — Port strict FMG helpers
- Add `_proxy_strict_list`, `get_device_interfaces_strict`, `get_device_routes_strict` from
  `$UP/app/fmg_client.py` (diff `3c4e1c6`) next to `get_device_routes_all_vdoms`.
- Port `$UP/tests/test_fmg_client_network_lookup.py`.
- Add a pin test: for one fixture payload, `get_device_interfaces_strict` and
  `get_device_interfaces_all_vdoms` return the same list (the cache relies on this equivalence).
- Commit.

## Task 3 — Config flags + route store
- `app/config.py`: `NETWORK_LOOKUP_CACHE = _env_flag(...)`, `NETWORK_ROUTES_REFRESH_MINUTES` (30),
  `NETWORK_ROUTES_MAX_AGE_MINUTES` (90), `NETWORK_ROUTES_WORKERS` (4), `NETWORK_ROUTES_MAX_ROUTES` (50000).
- `app/route_store.py` (model on `snapshot_store.py`, reuse `_Conn`/`_age`/`_pack`, schema id `route_store`):
  table `device_routes(adom, device, collected_at, status, error, truncated, blob, PRIMARY KEY(adom, device))`.
  API: `put_routes(adom, device, routes, truncated)`, `mark_failed(adom, device, error)` (keeps blob),
  `get_adom(adom) -> {device: {value, collected_at, age_seconds, truncated, status}}`,
  `delete_missing_devices(adom, keep)`, `delete_missing_adoms(keep)`, `max_age_seconds()`.
  `trim_route(r)` keeps only the keys `network_lookup.parse_route_prefix`/`classify_device` read
  (check the engine: ip_mask/prefix fields, type, interface, gateway, distance, metric, vdom, priority, status).
- Tests `tests/test_route_store.py`: round-trip, failed refresh keeps old blob, delete_missing, age, empty
  list stored as real answer, truncated flag.
- Commit.

## Task 4 — Collector job
- `app/route_cache.py`: `refresh(client=None)` single-flight (`_running` lock); for each non-`forti*` ADOM via
  `inventory.adoms/devices`, skip offline (`conn_status` present and != 1), fetch
  `get_device_routes_strict` in `ThreadPoolExecutor(NETWORK_ROUTES_WORKERS)`, trim, cap at
  `NETWORK_ROUTES_MAX_ROUTES` (set `truncated`), `put_routes` or `mark_failed`; a failed ADOM listing keeps
  that ADOM's rows; `init_scheduler(app)` returns False unless `NETWORK_LOOKUP_CACHE and AUDIT_SNAPSHOTS`;
  interval job id `network_routes` + `boot_warmup.defer("route_cache", ..., 3)`. Mirror
  `snapshot_cache.py` structure (`_make_client`, `_make_scheduler` seams for tests).
- Wire into `start_all_schedulers()` in `app/__init__.py` with an `_ROUTE_CACHE_STARTED` guard.
- Tests `tests/test_route_cache.py` (fake client): stores answers, failure keeps blob, offline skipped,
  cap sets truncated, single-flight, scheduler off when flags off.
- Commit.

## Task 5 — Lookup data layer
- `app/network_lookup_data.py`:
  - `collect_live(adom, devices)` = upstream's `_query_device` + 20-worker pool, moved out of the route.
  - `collect_cached(adom, devices)`: one `route_store.get_adom(adom)`; per device
    `snapshot_store.get_keys(adom, name, {"interfaces"})`; usable when age ≤ the respective max age.
    Missing/stale → that field `None` plus `error="no recent cached interfaces|routes"`. Offline/HA tagging
    as upstream. Truncated routes → add to `error` so the engine reports partial.
  - Both return `(device_results, as_of_iso_or_None)`; `as_of` = oldest `collected_at` used.
  - `cache_enabled()` = `Config.NETWORK_LOOKUP_CACHE and Config.AUDIT_SNAPSHOTS`.
- Tests: cached happy path equals live path output for the same fixture data (same `build_report`);
  stale routes → unknown not "no match"; snapshot store unreadable → every device unknown, no exception.
- Commit.

## Task 6 — Route
- Replace the upstream-inline handler with: parse (`network_lookup.parse_network`), device list through
  `inventory.devices(client, adom)`, `live = body.get("live") is True or not cache_enabled()`, call the matching
  collector, `build_report`, then add `source`, `data_as_of`. Keep upstream's 400/502/500 mapping
  (`upstream_api_error`, `internal_api_error`), `check_adom_access`, `tab_required("rule_hygiene")`.
- Port `$UP/tests/test_hygiene_routes_network_lookup.py`, then add: cache default path makes **zero** FMG proxy
  calls (fake client asserting no `get_device_*`), `live:true` bypasses the store and never writes it, flag off
  = live, non-bool `live` ignored, ADOM denied → 403.
- Commit.

## Task 7 — UI
- Copy `$UP/app/static/js/network_lookup.js` and the hygiene.html section; bump script `?v`.
- Change the intro text (no longer "queries every firewall live"). Add `<span id="nwSource">` ("Data as of 6 min
  ago (cached)" / "Live") in the results header and a `#nwLiveBtn` "Re-check live" that resubmits the last
  network with `live: true`. Render the age with `textContent`; hide the button when `source === "live"`.
- Manual check in the running app (dev server + collector with both flags): cached search, Re-check live,
  stale/unknown banner. Use the `run` skill/browser if available; otherwise state it was not exercised.
- Commit.

## Task 8 — Real-data checks (needs lab FMG; report results, do not guess)
- Pull one real `monitor/router/ipv4?vdom=*` payload (`scripts/fmg_spike.py` style); confirm connected-route
  `type` strings and blackhole markers against `CONNECTED_ROUTE_TYPES`/`BLACKHOLE_INTERFACES`; adjust constants
  + tests with a scrubbed fixture.
- `scripts/verify_network_routes_load.py` (model on `verify_snapshot_load.py`): synthetic fleet incl. one
  100k-route device; report blob size, refresh time, and lookup latency. Extend `SyntheticFMG` for the
  routes/interfaces endpoints if it lacks them. Confirm or change the cap default.
- Commit script + fixtures.

## Task 9 — Docs
- `CLAUDE.md`: add `network_lookup.py`, `network_lookup_data.py`, `route_store.py`, `route_cache.py` to the
  architecture list; a "Network Lookup" subsection under Rule Review (rules from upstream + cache/flag/age/live
  semantics); add the flag to the Scale foundations list and `.env` key list; `CHANGELOG.md` entry if present.
- Commit.

## Task 10 — Config-Delta staging lock (separate commit/PR-able)
- Test first (`tests/test_fmg_preview_lock.py` or the existing preview-lock tests): two ADOMs on the same
  FMG now block each other; different FMG base URLs do not.
- `app/fmg_client.py::_adom_preview_lock`: key on `base_url` only (keep signature; ADOM only in the timeout
  message), update docstring/comments. Port upstream's extra `install_preview` log lines
  (`task_failed`, `result_error`, `result_empty_message`, per-entry `entry:`, `NO_STAGE_TASK`,
  `PREVIEW_REJECTED`, `NO_PREVIEW_TASK`) and `"WARNING"` → `"WARN"` for the SKIP line, using this repo's
  structure (do not copy upstream's manual `__enter__/__exit__`).
- Check systemd units for `PrivateTmp` (see spec); note result in the commit message.
- Run `tests/test_pending_changes.py` and config-delta scheduler tests. Commit.

## Final
- `uv run pytest -q` (known pre-existing failure: `test_pending_status_cache.py::test_get_cache_status_initial`),
  `uv run ruff check && uv run ruff format --check`, `graphify update .`.
- Update memory `4thealth-web-sync-workflow.md` with: last upstream commit reviewed `7542cd5`, the cache
  design, and the "routes can't ride the snapshot batch" lesson.
- Do not push; leave on the feature branch for Alan to review.
