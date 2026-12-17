"""Backup engine — AES-256 ZIP creation, file collection, retention pruning."""

from __future__ import annotations

import datetime
import json
import os
import socket
import threading
from pathlib import Path

import pyzipper

from app.atomic_io import atomic_write_json

_BASE_DIR = Path(__file__).parent.parent
_CONFIG_PATH = _BASE_DIR / "backup_config.json"
_backup_lock = threading.Lock()

_BACKUP_FILES = [
    ".env",
    "users.json",
    "groups.json",
    "certs/cert.pem",
    "certs/key.pem",
    "infra_targets.json",
    "policy_db.json",
    "app_settings.json",
    "api_tokens.json",
    "smtp_config.json",
    "config_diff_jobs.json",
    "device_review_jobs.json",
    "backup_config.json",
    "summary_history.json",
]

_DEFAULT_CONFIG: dict = {
    "password": "",
    "backup_dir": "/var/backups/4thealth",
    "max_files": 20,
    "exclude_tls_key": False,
    "ftp": {
        "enabled": False,
        "protocol": "sftp",
        "host": "",
        "port": 22,
        "username": "",
        "password": "",
        "remote_dir": "/backups/4thealth",
    },
    "jobs": [],
}


# ── Config persistence ────────────────────────────────────────────────────────
#
# The two backup passwords are secrets, so they live in ``.env`` and never in
# backup_config.json:
#   BACKUP_ZIP_PASSWORD     encrypts the backup ZIP (AES-256)
#   BACKUP_REMOTE_PASSWORD  signs in to the FTP/SFTP/SCP server
# Older installs kept them in backup_config.json. Those values are still read
# (so backups keep working after an upgrade) until
# scripts/migrate_backup_passwords.py moves them to .env, but the app never
# writes them to the file again.

ZIP_PASSWORD_ENV = "BACKUP_ZIP_PASSWORD"
REMOTE_PASSWORD_ENV = "BACKUP_REMOTE_PASSWORD"


def _read_file() -> dict:
    if not _CONFIG_PATH.exists():
        return {}
    try:
        with open(_CONFIG_PATH) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _legacy_secrets(data: dict) -> tuple[str, str]:
    """Passwords an older version stored in backup_config.json, if any."""
    ftp = data.get("ftp") if isinstance(data.get("ftp"), dict) else {}
    return str(data.get("password") or ""), str(ftp.get("password") or "")


def password_status() -> dict:
    """Where each backup password comes from: ``env``, ``file`` (legacy) or ``missing``."""
    zip_legacy, remote_legacy = _legacy_secrets(_read_file())

    def _src(env_name: str, legacy: str) -> str:
        if os.environ.get(env_name):
            return "env"
        return "file" if legacy else "missing"

    return {
        "zip": _src(ZIP_PASSWORD_ENV, zip_legacy),
        "remote": _src(REMOTE_PASSWORD_ENV, remote_legacy),
    }


def _settings_only(cfg: dict) -> dict:
    """*cfg* without either password, as stored in backup_config.json."""
    out = {k: v for k, v in cfg.items() if k != "password"}
    ftp = cfg.get("ftp")
    if isinstance(ftp, dict):
        out["ftp"] = {k: v for k, v in ftp.items() if k != "password"}
    return out


def load_settings() -> dict:
    """Backup settings with defaults merged in and no passwords."""
    data = _settings_only(_read_file())
    merged = _settings_only(_DEFAULT_CONFIG)
    merged.update(data)
    # Deep-merge ftp sub-dict so partial on-disk values don't drop defaults
    merged["ftp"] = {**_settings_only(_DEFAULT_CONFIG)["ftp"], **data.get("ftp", {})}
    return merged


def with_secrets(cfg: dict) -> dict:
    """A copy of *cfg* with both passwords filled in for a run.

    ``.env`` wins; a password an older version left in *cfg* (read from
    backup_config.json) is the fallback.
    """
    zip_legacy, remote_legacy = _legacy_secrets(cfg)
    out = dict(cfg)
    out["password"] = os.environ.get(ZIP_PASSWORD_ENV) or zip_legacy
    ftp = cfg.get("ftp") if isinstance(cfg.get("ftp"), dict) else {}
    out["ftp"] = {
        **ftp,
        "password": os.environ.get(REMOTE_PASSWORD_ENV) or remote_legacy,
    }
    return out


def load_config() -> dict:
    """Settings plus the two passwords, for running a backup or a transfer."""
    zip_legacy, remote_legacy = _legacy_secrets(_read_file())
    cfg = load_settings()
    cfg["password"] = zip_legacy
    cfg["ftp"] = {**cfg["ftp"], "password": remote_legacy}
    return with_secrets(cfg)


def save_config(cfg: dict) -> None:
    """Save the backup settings. Passwords are never written to the file.

    Refused while a password still exists only in the file (not in .env),
    because saving would drop it and stop backups or transfers.
    """
    status = password_status()
    if "file" in status.values():
        raise ValueError(
            "Backup passwords are still in backup_config.json. Move them to .env "
            "first: python scripts/migrate_backup_passwords.py, then restart."
        )
    atomic_write_json(_CONFIG_PATH, _settings_only(cfg))


# ── Filename ──────────────────────────────────────────────────────────────────


def _make_filename() -> str:
    hostname = socket.gethostname().upper()
    now = datetime.datetime.now().astimezone()
    return f"{hostname}-BACKUP_{now.strftime('%Y-%m-%d_%H%M')}.zip"


# ── Retention ─────────────────────────────────────────────────────────────────


def _prune_backups(backup_dir: Path, max_files: int) -> None:
    archives = sorted(
        backup_dir.glob("*-BACKUP_*.zip"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in archives[max_files:]:
        try:
            old.unlink()
        except Exception:
            pass


# ── Core backup ───────────────────────────────────────────────────────────────


def create_backup(config: dict) -> tuple[Path, str]:
    """Write AES-256 ZIP to backup_dir, prune to max_files, return (path, filename).

    Thread-safe — acquires _backup_lock for the duration.
    """
    with _backup_lock:
        password: str = config.get("password", "")
        backup_dir = Path(config.get("backup_dir", "/var/backups/4thealth"))
        max_files = int(config.get("max_files", 20))
        exclude_tls_key = bool(config.get("exclude_tls_key", False))

        backup_dir.mkdir(parents=True, exist_ok=True)
        filename = _make_filename()
        dest = backup_dir / filename

        files = list(_BACKUP_FILES)
        if exclude_tls_key:
            files = [f for f in files if f != "certs/key.pem"]

        with pyzipper.AESZipFile(
            dest,
            "w",
            compression=pyzipper.ZIP_DEFLATED,
            encryption=pyzipper.WZ_AES,
        ) as zf:
            zf.setpassword(password.encode())
            for rel in files:
                src = _BASE_DIR / rel
                if src.exists():
                    zf.write(src, rel)

        _prune_backups(backup_dir, max_files)
        return dest, filename
