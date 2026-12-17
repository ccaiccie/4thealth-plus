"""Tests for the code-scanning (CodeQL) fixes.

Covers: error messages that no longer echo exception text, the login
``next`` open-redirect gap, the protocol-list split, preview task ids used in
file paths, and the SFTP/SCP host-key check.
"""

from __future__ import annotations

import smtplib
import socket
import uuid
from unittest.mock import MagicMock, patch

import paramiko
import pytest

from app import errors

# ── app/errors.py ─────────────────────────────────────────────────────────────


def test_public_message_uses_first_arg_text():
    assert errors.public_message(ValueError("port must be 1-65535")) == (
        "port must be 1-65535"
    )


def test_public_message_falls_back_when_empty():
    assert errors.public_message(ValueError()) == errors.DEFAULT_PUBLIC
    assert errors.public_message(KeyError(42), "nope") == "nope"


def test_internal_error_logs_detail_and_hides_it():
    with patch("app.errors.app_log") as log:
        msg = errors.internal_error("unit", "Backup failed", OSError("/secret/path"))
    assert msg == "Backup failed. Details are in the server log."
    assert "/secret/path" not in msg
    logged = log.call_args.args[2]
    assert "OSError" in logged and "/secret/path" in logged


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (socket.gaierror("detail-xyz"), "Host name could not be resolved"),
        (ConnectionRefusedError(111, "detail-xyz"), "Connection refused"),
        (TimeoutError("detail-xyz"), "Connection timed out"),
        (smtplib.SMTPAuthenticationError(535, b"detail-xyz"), "Sign-in failed"),
        (paramiko.AuthenticationException("detail-xyz"), "Sign-in failed"),
        (RuntimeError("detail-xyz"), "Connection failed"),
    ],
)
def test_connection_error_maps_type_to_fixed_message(exc, expected):
    with patch("app.errors.app_log"):
        msg = errors.connection_error("unit", exc)
    assert msg.startswith(expected)
    assert "detail-xyz" not in msg


def test_ai_error_shows_llm_error_text_only():
    from app.llm.base import LLMError

    assert errors.ai_error(
        "unit", LLMError("ANTHROPIC_API_KEY is not set in .env")
    ) == ("ANTHROPIC_API_KEY is not set in .env")
    with patch("app.errors.app_log"):
        msg = errors.ai_error("unit", RuntimeError("Traceback internals"))
    assert "internals" not in msg and "AI request failed" in msg


def test_device_error_shows_fmg_error_text_only():
    from app.fmg_client import FMGError

    assert errors.device_error("unit", "Check failed", FMGError("FW1: HTTP 500")) == (
        "FW1: HTTP 500"
    )
    with patch("app.errors.app_log"):
        msg = errors.device_error("unit", "Check failed", KeyError("vdom"))
    assert msg == "Check failed. Details are in the server log."


def test_provider_failure_message_has_type_not_text(monkeypatch):
    from app.config import Config
    from app.llm.base import LLMError
    from app.llm.claude_provider import ClaudeProvider

    monkeypatch.setattr(Config, "ANTHROPIC_API_KEY", "test-key")
    provider = ClaudeProvider()
    fake_anthropic = MagicMock()
    fake_anthropic.Anthropic.return_value.messages.create.side_effect = ValueError(
        "key sk-live-123 rejected"
    )
    with (
        patch.dict("sys.modules", {"anthropic": fake_anthropic}),
        patch("app.ai_usage.record_usage"),
        patch("app.llm.claude_provider.app_log"),
        pytest.raises(LLMError) as info,
    ):
        provider.narrate("sys", "user", feature="t")
    assert "ValueError" in str(info.value)
    assert "sk-live-123" not in str(info.value)


# ── Login "next" redirect ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "/\\evil.example",
        "/\\\\evil.example",
        "\\\\evil.example",
        "//evil.example",
        "https://evil.example",
        "/\\/evil.example",
    ],
)
def test_login_next_never_leaves_the_site(url):
    """The value the login view redirects to is the cleaned one; it must not
    have a host or scheme, and must not start with // (protocol-relative)."""
    from urllib.parse import urlparse

    from app.routes.auth_routes import _clean_next, _safe_redirect

    target = _clean_next(url)
    if _safe_redirect(target):
        parsed = urlparse(target)
        assert not parsed.netloc and not parsed.scheme
        assert not target.startswith("//") and "\\" not in target


def test_safe_redirect_allows_local_paths():
    from app.routes.auth_routes import _safe_redirect

    assert _safe_redirect("/inventory?adom=root") is True
    assert _safe_redirect("/login") is False


# ── Protocol list split (ReDoS) ───────────────────────────────────────────────


def test_split_protocols_keeps_behaviour():
    from app.planner.matching import _split_protocols

    assert _split_protocols("tcp, udp and sctp") == ["tcp", "udp", "sctp"]
    assert _split_protocols("TCP and tcp") == ["tcp"]
    assert _split_protocols("tcpandudp") == ["tcp", "udp"]


def test_split_protocols_is_fast_on_long_whitespace():
    import time

    from app.planner.matching import _split_protocols

    start = time.perf_counter()
    _split_protocols("tcp" + " " * 20000 + "x")
    assert time.perf_counter() - start < 1.0


# ── Preview task ids ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", ["../../etc/passwd", "..", "abc", "", "a/b"])
def test_task_path_refuses_non_uuid_ids(bad):
    from app.routes import pending_changes_routes as pc

    assert pc._task_path(bad) is None
    assert pc._read_task(bad) is None


def test_task_path_accepts_uuid_inside_task_dir():
    from app.routes import pending_changes_routes as pc

    tid = str(uuid.uuid4())
    path = pc._task_path(tid)
    assert path is not None and path.name == f"{tid}.json"
    assert str(path).startswith(str(pc._TASK_DIR.resolve()))


def test_write_task_refuses_bad_id():
    from app.routes import pending_changes_routes as pc

    with pytest.raises(ValueError):
        pc._write_task("../x", {})


# ── SFTP/SCP host keys ────────────────────────────────────────────────────────


def test_ssh_client_rejects_unknown_hosts(tmp_path, monkeypatch):
    from app import backup_scheduler as bs

    monkeypatch.setenv("BACKUP_SSH_KNOWN_HOSTS", str(tmp_path / "none"))
    client = bs._ssh_client()
    assert isinstance(client._policy, paramiko.RejectPolicy)


def test_ssh_client_loads_app_known_hosts(tmp_path, monkeypatch):
    from app import backup_scheduler as bs

    key = paramiko.RSAKey.generate(1024)
    kh = tmp_path / "known_hosts"
    kh.write_text(f"backup.example {key.get_name()} {key.get_base64()}\n")
    monkeypatch.setenv("BACKUP_SSH_KNOWN_HOSTS", str(kh))
    client = bs._ssh_client()
    assert "backup.example" in client.get_host_keys()


def test_test_connection_explains_untrusted_host(monkeypatch, tmp_path):
    from app import backup_scheduler as bs

    monkeypatch.setenv("BACKUP_SSH_KNOWN_HOSTS", str(tmp_path / "kh"))
    fake = MagicMock()
    fake.connect.side_effect = paramiko.SSHException(
        "Server 'backup.example' not found in known_hosts"
    )
    with patch.object(bs, "_ssh_client", return_value=fake):
        res = bs.test_connection(
            {"protocol": "sftp", "host": "backup.example", "port": 22}
        )
    assert res["success"] is False
    assert "not trusted" in res["message"] and "ssh-keyscan" in res["message"]
    fake.close.assert_called_once()


def test_transfer_file_refuses_untrusted_host(monkeypatch, tmp_path):
    from app import backup_scheduler as bs

    fake = MagicMock()
    fake.connect.side_effect = paramiko.SSHException(
        "Server 'backup.example' not found in known_hosts"
    )
    src = tmp_path / "b.zip"
    src.write_bytes(b"x")
    with (
        patch.object(bs, "_ssh_client", return_value=fake),
        pytest.raises(Exception) as info,
    ):
        bs.transfer_file(
            {"protocol": "sftp", "host": "backup.example", "port": 22}, src, "b.zip"
        )
    assert "not trusted" in str(info.value)
    fake.open_sftp.assert_not_called()
