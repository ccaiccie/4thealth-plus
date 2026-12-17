"""Backup passwords live in .env, never in backup_config.json.

Covers the engine (env first, legacy file fallback, save refused while a
password is only in the file), the scheduled run, and the one-time move
script scripts/migrate_backup_passwords.py.
"""
import importlib.util
import io
import json
import stat
from pathlib import Path
from unittest import mock

import pytest
from dotenv import dotenv_values

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "migrate_backup_passwords.py"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("BACKUP_ZIP_PASSWORD", raising=False)
    monkeypatch.delenv("BACKUP_REMOTE_PASSWORD", raising=False)


@pytest.fixture
def engine(tmp_path, monkeypatch):
    import app.backup_engine as eng
    monkeypatch.setattr(eng, "_CONFIG_PATH", tmp_path / "backup_config.json")
    return eng


def _write_legacy(path: Path, zip_pw="old-zip", remote_pw="old-ftp", **extra):
    cfg = {"password": zip_pw, "backup_dir": "/b", "max_files": 5,
           "ftp": {"enabled": True, "host": "h", "password": remote_pw}, "jobs": []}
    cfg.update(extra)
    path.write_text(json.dumps(cfg))
    return cfg


# ── engine ────────────────────────────────────────────────────────────────────

def test_env_passwords_are_used(engine, monkeypatch):
    monkeypatch.setenv("BACKUP_ZIP_PASSWORD", "env-zip")
    monkeypatch.setenv("BACKUP_REMOTE_PASSWORD", "env-ftp")
    cfg = engine.load_config()
    assert cfg["password"] == "env-zip"
    assert cfg["ftp"]["password"] == "env-ftp"
    assert engine.password_status() == {"zip": "env", "remote": "env"}


def test_legacy_file_passwords_still_work_after_upgrade(engine, tmp_path):
    _write_legacy(tmp_path / "backup_config.json")
    cfg = engine.load_config()
    assert cfg["password"] == "old-zip"
    assert cfg["ftp"]["password"] == "old-ftp"
    assert engine.password_status() == {"zip": "file", "remote": "file"}
    assert "password" not in engine.load_settings()


def test_env_wins_over_legacy_file(engine, tmp_path, monkeypatch):
    _write_legacy(tmp_path / "backup_config.json")
    monkeypatch.setenv("BACKUP_ZIP_PASSWORD", "env-zip")
    assert engine.load_config()["password"] == "env-zip"
    assert engine.password_status()["zip"] == "env"


def test_save_refused_while_a_password_is_only_in_the_file(engine, tmp_path, monkeypatch):
    path = tmp_path / "backup_config.json"
    _write_legacy(path)
    monkeypatch.setenv("BACKUP_ZIP_PASSWORD", "env-zip")  # remote still file-only
    with pytest.raises(ValueError, match="migrate_backup_passwords"):
        engine.save_config(engine.load_settings())
    assert json.loads(path.read_text())["ftp"]["password"] == "old-ftp"


def test_save_strips_legacy_passwords_once_both_are_in_env(engine, tmp_path, monkeypatch):
    path = tmp_path / "backup_config.json"
    _write_legacy(path)
    monkeypatch.setenv("BACKUP_ZIP_PASSWORD", "env-zip")
    monkeypatch.setenv("BACKUP_REMOTE_PASSWORD", "env-ftp")
    engine.save_config(engine.load_settings())
    text = path.read_text()
    assert "old-zip" not in text and "old-ftp" not in text
    assert json.loads(text)["ftp"]["host"] == "h"


# ── scheduled run ─────────────────────────────────────────────────────────────

def test_scheduled_run_uses_env_passwords_and_never_writes_them(
    engine, tmp_path, monkeypatch
):
    import app.backup_scheduler as sched
    path = tmp_path / "backup_config.json"
    monkeypatch.setattr(sched, "_CONFIG_PATH", path)
    path.write_text(json.dumps({
        "backup_dir": str(tmp_path / "bk"), "max_files": 5,
        "ftp": {"enabled": False, "protocol": "sftp", "host": "", "port": 22,
                "username": "", "remote_dir": "/"},
        "jobs": [{"id": "j1", "name": "T", "days_of_week": ["MON"],
                  "time": "02:00", "enabled": True, "runs": []}],
    }))
    monkeypatch.setenv("BACKUP_ZIP_PASSWORD", "env-zip")
    monkeypatch.setenv("BACKUP_REMOTE_PASSWORD", "env-ftp")

    fake = tmp_path / "bk" / "SERVER-BACKUP.zip"
    fake.parent.mkdir(parents=True)
    fake.write_bytes(b"x")
    with mock.patch("app.backup_scheduler.backup_engine.create_backup",
                    return_value=(fake, fake.name)) as create:
        sched._execute_job("j1")

    used = create.call_args.args[0]
    assert used["password"] == "env-zip"
    assert used["ftp"]["password"] == "env-ftp"
    text = path.read_text()
    assert "env-zip" not in text and "env-ftp" not in text
    assert json.loads(text)["jobs"][0]["runs"][0]["status"] == "success"


# ── migration script ──────────────────────────────────────────────────────────

def _script():
    spec = importlib.util.spec_from_file_location("migrate_backup_passwords", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migrate_moves_both_passwords_to_env(tmp_path):
    _write_legacy(tmp_path / "backup_config.json")
    (tmp_path / ".env").write_text("SECRET_KEY=abc\n")
    out = io.StringIO()
    assert _script().migrate(tmp_path, out=out) == 0

    env = dotenv_values(tmp_path / ".env")
    assert env["SECRET_KEY"] == "abc"
    assert env["BACKUP_ZIP_PASSWORD"] == "old-zip"
    assert env["BACKUP_REMOTE_PASSWORD"] == "old-ftp"
    cfg = json.loads((tmp_path / "backup_config.json").read_text())
    assert "password" not in cfg and "password" not in cfg["ftp"]
    assert cfg["ftp"]["host"] == "h" and cfg["max_files"] == 5
    assert "Restart" in out.getvalue()
    assert "old-zip" not in out.getvalue()


def test_migrate_dry_run_changes_nothing(tmp_path):
    path = tmp_path / "backup_config.json"
    _write_legacy(path)
    before = path.read_text()
    assert _script().migrate(tmp_path, dry_run=True, out=io.StringIO()) == 0
    assert path.read_text() == before
    assert not (tmp_path / ".env").exists()


@pytest.mark.parametrize("pw", ['p"a$s#w rd!', "plain", " spaced ", "$dollar"])
def test_migrate_quotes_values_so_they_read_back_exactly(tmp_path, pw):
    _write_legacy(tmp_path / "backup_config.json", zip_pw=pw, remote_pw="")
    assert _script().migrate(tmp_path, out=io.StringIO()) == 0
    assert dotenv_values(tmp_path / ".env")["BACKUP_ZIP_PASSWORD"] == pw
    assert "BACKUP_REMOTE_PASSWORD" not in dotenv_values(tmp_path / ".env")


@pytest.mark.parametrize("pw", ["abc${HOME}def", "it's", "back\\slash", "two\nlines"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_migrate_refuses_a_value_env_would_change(tmp_path, pw, dry_run):
    path = tmp_path / "backup_config.json"
    _write_legacy(path, zip_pw=pw)
    before = path.read_text()
    out = io.StringIO()
    assert _script().migrate(tmp_path, dry_run=dry_run, out=out) == 1
    assert path.read_text() == before
    assert not (tmp_path / ".env").exists()
    assert "BACKUP_ZIP_PASSWORD" in out.getvalue()


def test_migrate_keeps_existing_env_value(tmp_path):
    _write_legacy(tmp_path / "backup_config.json")
    (tmp_path / ".env").write_text("BACKUP_ZIP_PASSWORD=already\n")
    assert _script().migrate(tmp_path, out=io.StringIO()) == 0
    env = dotenv_values(tmp_path / ".env")
    assert env["BACKUP_ZIP_PASSWORD"] == "already"
    assert env["BACKUP_REMOTE_PASSWORD"] == "old-ftp"
    assert (tmp_path / ".env").read_text().count("BACKUP_ZIP_PASSWORD") == 1


def test_migrate_creates_private_env_file(tmp_path):
    _write_legacy(tmp_path / "backup_config.json")
    assert _script().migrate(tmp_path, out=io.StringIO()) == 0
    mode = stat.S_IMODE((tmp_path / ".env").stat().st_mode)
    assert mode == 0o600


def test_migrate_without_config_or_passwords_is_a_no_op(tmp_path):
    assert _script().migrate(tmp_path, out=io.StringIO()) == 0
    (tmp_path / "backup_config.json").write_text(json.dumps({"backup_dir": "/b"}))
    assert _script().migrate(tmp_path, out=io.StringIO()) == 0
    assert not (tmp_path / ".env").exists()
