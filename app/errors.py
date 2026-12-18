"""Turning exceptions into messages that are safe to send to the browser.

Two kinds of failure reach a route's ``except`` clause:

* **Expected errors** the app raises on purpose with a message written for the
  person using it, such as a validator's ``ValueError("Name is required")``, a
  ``KeyError("Job not found")`` or the app's own error classes. Show the message
  with :func:`public_message`: it returns the message text only, never the
  exception's type, repr or traceback.
* **Unexpected failures** (a library, the network, the disk, an AI provider)
  whose text can carry file paths, hostnames, SQL or upstream responses. Log
  them in full with :func:`internal_error` and show a fixed message instead.

Never put ``str(exc)``, ``repr(exc)`` or a traceback in a response.
"""

from __future__ import annotations

from app.app_logger import app_log

DEFAULT_PUBLIC = "The request could not be completed."


def public_message(exc: BaseException, fallback: str = DEFAULT_PUBLIC) -> str:
    """The message an expected, app-raised error was written with."""
    msg = exc.args[0] if exc.args else ""
    if isinstance(msg, str) and msg.strip():
        return msg
    return fallback


def internal_error(component: str, message: str, exc: BaseException) -> str:
    """Log an unexpected failure in full; return ``message`` for the browser.

    ``message`` is a fixed sentence such as "Could not run the self-test"; the
    returned text adds a pointer to the server log.
    """
    app_log("ERROR", component, f"{message}: {type(exc).__name__}: {exc}")
    return f"{message}. Details are in the server log."


def connection_error(component: str, exc: BaseException) -> str:
    """A fixed, useful message for a failed connection test; details are logged.

    Connection tests (SMTP, FTP/SFTP, 4tLog) are diagnostics, so the kind of
    failure is shown (name lookup, refused, timeout, TLS, sign-in) without the
    library's own text.
    """
    import socket
    import ssl

    label = "Connection failed"
    try:
        import requests

        if isinstance(exc, requests.exceptions.SSLError):
            label = "TLS/SSL error (certificate or protocol)"
        elif isinstance(exc, requests.Timeout):
            label = "Connection timed out"
        elif isinstance(exc, requests.ConnectionError):
            label = "Could not connect"
    except ImportError:  # pragma: no cover
        pass
    if label == "Connection failed":
        if isinstance(exc, socket.gaierror):
            label = "Host name could not be resolved"
        elif isinstance(exc, ConnectionRefusedError):
            label = "Connection refused"
        elif isinstance(exc, (TimeoutError, socket.timeout)):
            label = "Connection timed out"
        elif isinstance(exc, ssl.SSLError):
            label = "TLS/SSL error (certificate or protocol)"
        elif _is_auth_failure(exc):
            label = "Sign-in failed (check the username and password)"
    return internal_error(component, label, exc)


def _is_auth_failure(exc: BaseException) -> bool:
    import ftplib
    import smtplib

    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return True
    if isinstance(exc, ftplib.error_perm) and str(exc).startswith("530"):
        return True
    try:
        import paramiko

        return isinstance(exc, paramiko.AuthenticationException)
    except ImportError:  # pragma: no cover
        return False


def ai_error(component: str, exc: BaseException) -> str:
    """Message for a failed AI request.

    LLMError messages are written by this app (missing key, provider call
    failed with the error type, empty response) and are safe to show. Any
    other exception is unexpected: log it and show a fixed sentence.
    """
    from app.llm.base import LLMError

    if isinstance(exc, LLMError):
        return public_message(exc, "The AI request failed.")
    return internal_error(component, "The AI request failed", exc)


def device_error(component: str, message: str, exc: BaseException) -> str:
    """Per-device or per-package failure inside a bulk run.

    FMGError messages are written by this app (FMG status code, URL, device
    name) and help the operator see which device failed and why, so they are
    shown. Anything else is unexpected: logged, fixed message shown.
    """
    from app.fmg_client import FMGError

    if isinstance(exc, FMGError):
        return public_message(exc, message)
    return internal_error(component, message, exc)
