#!/usr/bin/env python3
"""Move the backup passwords from backup_config.json into .env (one time).

Older versions of 4THealth+ stored two secrets in backup_config.json:

* ``password``      the ZIP encryption password   -> BACKUP_ZIP_PASSWORD
* ``ftp.password``  the FTP/SFTP/SCP server login  -> BACKUP_REMOTE_PASSWORD

This script appends each one to .env (unless .env already sets it), then
removes both from backup_config.json. .env is written first, so a failure
part way never loses a password. No plain-text copy is kept.

Run it from the project root (or pass --root), then restart 4THealth+:

    python scripts/migrate_backup_passwords.py --dry-run   # show what would change
    python scripts/migrate_backup_passwords.py
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
from pathlib import Path

from dotenv import dotenv_values

ZIP_PASSWORD_ENV = "BACKUP_ZIP_PASSWORD"
REMOTE_PASSWORD_ENV = "BACKUP_REMOTE_PASSWORD"


# .env is read three ways: python-dotenv, systemd's EnvironmentFile= and
# Docker Compose's env_file. A single-quoted value means the same to all three
# only if it has no quote, backslash, ${ or line break.
_UNSAFE = ("'", "\\", "${", "\n", "\r")


def env_safe(value: str) -> bool:
    """True if *value* reads back unchanged however .env is loaded."""
    return not any(bad in value for bad in _UNSAFE)


def quote_env_value(value: str) -> str:
    """Single-quote *value* for .env (callers check env_safe() first)."""
    return f"'{value}'"


def _atomic_write(path: Path, text: str, mode: int | None) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def migrate(root: Path, dry_run: bool = False, out=sys.stdout) -> int:
    """Run the move. Returns a process exit code."""
    cfg_path = root / "backup_config.json"
    env_path = root / ".env"

    if not cfg_path.exists():
        print("No backup_config.json here, nothing to move.", file=out)
        return 0
    try:
        cfg = json.loads(cfg_path.read_text())
    except (OSError, ValueError) as exc:
        print(f"Could not read {cfg_path.name}: {exc.__class__.__name__}", file=out)
        return 1
    if not isinstance(cfg, dict):
        print(f"{cfg_path.name} is not a JSON object, nothing changed.", file=out)
        return 1

    ftp = cfg.get("ftp") if isinstance(cfg.get("ftp"), dict) else {}
    found = {
        ZIP_PASSWORD_ENV: str(cfg.get("password") or ""),
        REMOTE_PASSWORD_ENV: str(ftp.get("password") or ""),
    }
    if not any(found.values()) and "password" not in cfg and "password" not in ftp:
        print("No passwords in backup_config.json, nothing to move.", file=out)
        return 0

    existing = dotenv_values(env_path) if env_path.exists() else {}
    to_add: dict[str, str] = {}
    for name, value in found.items():
        if not value:
            continue
        if existing.get(name):
            if existing[name] != value:
                print(
                    f"{name} is already set in .env with a different value. "
                    "Keeping the .env value; the old one in backup_config.json "
                    "will be removed.",
                    file=out,
                )
            else:
                print(f"{name} is already set in .env.", file=out)
            continue
        to_add[name] = value

    bad = [name for name, value in to_add.items() if not env_safe(value)]
    if bad:
        print(
            f"{', '.join(bad)} contains a quote ('), backslash, ${{ or line break, "
            "which .env can't hold reliably. Nothing changed. Pick a new password "
            "without those characters (for the ZIP password, keep the old one to "
            "open older backups), add it to .env by hand and restart.",
            file=out,
        )
        return 1

    for name in to_add:
        print(f"{'Would add' if dry_run else 'Adding'} {name} to .env.", file=out)
    print(
        f"{'Would remove' if dry_run else 'Removing'} the passwords from "
        "backup_config.json.",
        file=out,
    )
    if dry_run:
        print("Dry run: nothing changed.", file=out)
        return 0

    # 1. .env first, so a password is never only in memory.
    if to_add:
        old = env_path.read_text() if env_path.exists() else ""
        lines = [old.rstrip("\n")] if old.strip() else []
        lines.append("# Backup passwords (moved from backup_config.json)")
        lines += [f"{name}={quote_env_value(v)}" for name, v in to_add.items()]
        text = "\n".join(lines) + "\n"
        check = dotenv_values(stream=io.StringIO(text))
        if any(check.get(name) != value for name, value in to_add.items()):
            print(".env would not read back as written. Nothing changed.", file=out)
            return 1
        mode = None if env_path.exists() else 0o600
        _atomic_write(env_path, text, mode)

    # 2. Then drop both passwords from backup_config.json.
    cfg.pop("password", None)
    if isinstance(cfg.get("ftp"), dict):
        cfg["ftp"].pop("password", None)
    _atomic_write(cfg_path, json.dumps(cfg, indent=2) + "\n", None)

    print("Done. Restart 4THealth+ so it reads the new .env values.", file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="4THealth+ project folder (default: this checkout)",
    )
    parser.add_argument("--dry-run", action="store_true", help="show what would change")
    args = parser.parse_args(argv)
    return migrate(args.root, dry_run=args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
