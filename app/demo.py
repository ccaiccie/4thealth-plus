"""Demo mode (``DEMO_MODE=true``): run 4tHealth+ with no FortiManager at all.

What it changes, and nothing else:

* **FortiManager** -- every :class:`~app.fmg_client.FMGClient` talks to the
  synthetic, read-only appliance in :mod:`app.demo_fmg`. A client for any host
  that is not a ``*.demo.invalid`` demo host is refused before it can send a
  request, so a real FortiManager can never be contacted in demo mode.
* **Data** -- users, groups, settings, API tokens, infrastructure targets, SMTP
  and log-source settings are read from the seed files in ``app/demo_data/``,
  and every file or SQLite database the app writes at runtime is kept under
  ``.demo-data/`` (:func:`activate`). A demo never reads or writes the
  operator's own ``users.json``, ``groups.json``, ``*.db`` and so on.
* **Outbound traffic** -- RADIUS and SNMP are forced off (``app/config.py``);
  email, FTP backups, the 4tLog log-usage lookup and AI Assist refuse to run
  (:func:`refuse_outbound`); schedulers that send mail or copy files are not
  started (:data:`SKIPPED_SCHEDULERS`).
* **Writes** -- every change through the Admin API, the Zone Policy database,
  PSIRT advisory closes and 4tSuite group pushes answers 403; read-only actions
  such as the FMG API Self-Test still work (:func:`blocked_write`).
* **UI** -- a banner on every page, and the demo sign-ins on the login page.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

_REPO_ROOT = Path(__file__).parent.parent
DEMO_DATA_DIR = Path(__file__).parent / "demo_data"
# Runtime files a demo writes (caches, SQLite stores). Git-ignored.
RUNTIME_DIR = _REPO_ROOT / ".demo-data"

# Public on purpose: shown on the login page in demo mode, valid only against
# the seed users in app/demo_data/users.json.
DEMO_USERS = (("demo-admin", "admin"), ("demo-viewer", "viewer"))
DEMO_PASSWORD = "gatecrest-demo"

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Mutating-method endpoints that change nothing and stay available in demo mode.
READ_ONLY_POST_ENDPOINTS = frozenset(
    {
        "admin.api_fmg_selftest",
        "admin.api_naming_standards_parse",
    }
)
# Path prefixes whose POST/PUT/PATCH/DELETE change stored configuration.
_BLOCKED_PREFIXES = (
    "/admin/api/",
    "/4tsuite/",
    "/api/zone/backup",
    "/api/zone/restore",
    "/api/zone/policy/",
    "/api/zone/subnet/",
    "/api/zone/zone/",
    "/api/audit-review/psirt/advisories/",
)
BLOCKED_MESSAGE = (
    "Demo mode: changes are disabled. This instance runs on synthetic data."
)

# Seed files: (module, attribute, seed file name). Read from app/demo_data/.
_SEEDED = (
    ("app.auth", "USERS_FILE", "users.json"),
    ("app.groups", "GROUPS_FILE", "groups.json"),
    ("app.app_settings", "_SETTINGS_PATH", "app_settings.json"),
    ("app.api_tokens", "_TOKENS_PATH", "api_tokens.json"),
    ("app.smtp_client", "_CONFIG_PATH", "smtp_config.json"),
    ("app.log_source", "_CONFIG_PATH", "log_source_config.json"),
)
# Runtime stores: (module, attribute, file name). Kept under RUNTIME_DIR.
_RUNTIME = (
    ("app.zone_db", "DB_PATH", "policy_db.json"),
    ("app.summary_history", "_HISTORY_PATH", "summary_history.json"),
    ("app.license_status_cache", "_STORE_PATH", "license_status.json"),
    ("app.device_backup_cache", "_STORE_PATH", "device_backup.json"),
    ("app.backup_engine", "_CONFIG_PATH", "backup_config.json"),
    ("app.backup_scheduler", "_CONFIG_PATH", "backup_config.json"),
    ("app.package_change_alerts", "_RULES_PATH", "package_change_alerts.json"),
    ("app.config_diff_scheduler", "_JOBS_PATH", "config_diff_jobs.json"),
    ("app.device_review_scheduler", "_JOBS_PATH", "device_review_jobs.json"),
    ("app.rule_hygiene_scheduler", "_JOBS_PATH", "rule_hygiene_jobs.json"),
    ("app.nat_report_scheduler", "_JOBS_PATH", "nat_report_jobs.json"),
    ("app.rule_policy_scheduler", "_JOBS_PATH", "rule_policy_jobs.json"),
    ("app.executive_briefing_scheduler", "_CONFIG_PATH", "executive_briefing.json"),
    ("app.ai_usage", "_DB_PATH", "ai_usage.db"),
    ("app.host_metrics", "_DB_PATH", "host_metrics.db"),
    ("app.login_metrics", "_DB_PATH", "login_events.db"),
    ("app.psirt_store", "_DB_PATH", "psirt.db"),
    ("app.collector_store", "_DB_PATH", "collector_state.db"),
)

# Schedulers that send email, copy files off the box or push reports out.
# start_all_schedulers() skips them in demo mode (app.config "_<KEY>_STARTED").
SKIPPED_SCHEDULERS = frozenset(
    {
        "_CONFIG_DIFF_SCHEDULER_STARTED",
        "_DR_SCHEDULER_STARTED",
        "_EXEC_BRIEFING_SCHEDULER_STARTED",
        "_RH_SCHEDULER_STARTED",
        "_NAT_SCHEDULER_STARTED",
        "_RP_SCHEDULER_STARTED",
        "_BACKUP_SCHEDULER_STARTED",
        "_DEVICE_BACKUP_SCHEDULER_STARTED",
    }
)


class DemoRefused(RuntimeError):
    """An outbound action (email, FTP, remote lookup, AI) refused in demo mode."""


def enabled() -> bool:
    from app.config import Config

    return bool(getattr(Config, "DEMO_MODE", False))


def refuse_outbound(what: str) -> None:
    """Raise :class:`DemoRefused` if demo mode is on; otherwise do nothing."""
    if enabled():
        raise DemoRefused(f"Demo mode: {what} is disabled.")


def _seed(name: str) -> Path:
    return DEMO_DATA_DIR / name


def activate(set_attr=setattr, runtime_dir: Path | None = None) -> None:
    """Point every JSON/SQLite store at demo seed files and a demo runtime dir.

    ``set_attr`` exists for tests (pass ``monkeypatch.setattr``), as does
    ``runtime_dir`` (pass ``tmp_path``). Refuses to activate if a seeded
    infrastructure target is not a demo host.
    """
    import importlib

    from app.demo_fmg import is_demo_host

    targets = json.loads(_seed("infra_targets.json").read_text())
    real = [t.get("host") for t in targets if not is_demo_host(t.get("host", ""))]
    if real:
        raise RuntimeError(f"Demo seed lists non-demo infrastructure hosts: {real}")

    runtime = Path(runtime_dir) if runtime_dir is not None else RUNTIME_DIR
    runtime.mkdir(parents=True, exist_ok=True)

    for module, attr, name in _SEEDED:
        set_attr(importlib.import_module(module), attr, _seed(name))
    for module, attr, name in _RUNTIME:
        target = runtime / name
        seed = _seed(name)
        if seed.exists() and not target.exists():
            shutil.copyfile(seed, target)
        set_attr(importlib.import_module(module), attr, target)
    # collector_store prefers COLLECTOR_DB_PATH; a demo must not use a real one.
    if os.environ.get("COLLECTOR_DB_PATH"):
        set_attr(
            importlib.import_module("app.collector_store"),
            "_db_path",
            lambda: runtime / "collector_state.db",
        )


def blocked_write(method: str, path: str, endpoint: str | None) -> bool:
    """True if this request would change stored state and demo mode must refuse it."""
    if method.upper() not in WRITE_METHODS or endpoint in READ_ONLY_POST_ENDPOINTS:
        return False
    return path.startswith(_BLOCKED_PREFIXES)
