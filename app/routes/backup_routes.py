"""Admin API endpoints for the Backup feature.

All routes are admin-only. Blueprint is registered at no URL prefix — every
route declares its full path (e.g. /admin/api/backup/*).
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request, send_file

from app import backup_engine, backup_scheduler
from app.decorators import admin_required as _admin_required
from app.errors import internal_error, public_message

bp = Blueprint("backup", __name__)


# ── Config ────────────────────────────────────────────────────────────────────
#
# Passwords are not part of this API: they live in .env (BACKUP_ZIP_PASSWORD,
# BACKUP_REMOTE_PASSWORD). GET reports only where each one comes from.

_ZIP_MISSING = (
    "Backup password not set. Add BACKUP_ZIP_PASSWORD to .env and restart 4THealth+."
)


@bp.get("/admin/api/backup/config")
@_admin_required
def backup_get_config():
    cfg = backup_engine.load_settings()
    # jobs live separately in the scheduler — don't expose them here
    cfg.pop("jobs", None)
    cfg["passwords"] = backup_engine.password_status()
    cfg["password_env"] = {
        "zip": backup_engine.ZIP_PASSWORD_ENV,
        "remote": backup_engine.REMOTE_PASSWORD_ENV,
    }
    return jsonify(cfg)


@bp.put("/admin/api/backup/config")
@_admin_required
def backup_put_config():
    data = request.get_json(force=True) or {}
    existing = backup_engine.load_settings()

    ftp_in = data.get("ftp", existing.get("ftp", {}))
    ftp_in = ftp_in if isinstance(ftp_in, dict) else {}
    ftp = {
        **existing.get("ftp", {}),
        **{k: v for k, v in ftp_in.items() if k != "password"},
    }

    try:
        cfg = {
            **existing,
            "backup_dir": data.get(
                "backup_dir", existing.get("backup_dir", "/var/backups/4thealth")
            ),
            "max_files": int(data.get("max_files", existing.get("max_files", 20))),
            "exclude_tls_key": bool(
                data.get("exclude_tls_key", existing.get("exclude_tls_key", False))
            ),
            "ftp": ftp,
        }
        backup_engine.save_config(cfg)
    except ValueError as exc:
        return jsonify({"error": public_message(exc)}), 400

    return jsonify({"ok": True})


# ── One-time backup ───────────────────────────────────────────────────────────


@bp.post("/admin/api/backup/run-now")
@_admin_required
def backup_run_now():
    cfg = backup_engine.load_config()
    if not cfg.get("password"):
        return jsonify({"error": _ZIP_MISSING}), 400

    try:
        path, filename = backup_engine.create_backup(cfg)
    except Exception as exc:
        return jsonify({"error": internal_error("backup", "Backup failed", exc)}), 500

    resp = send_file(
        path,
        mimetype="application/zip",
        as_attachment=True,
        download_name=filename,
    )
    resp.headers["X-Backup-Filename"] = filename
    return resp


# ── FTP/SFTP test connection ──────────────────────────────────────────────────


@bp.post("/admin/api/backup/ftp/test")
@_admin_required
def backup_ftp_test():
    ftp_in = request.get_json(force=True) or {}
    ftp_in = ftp_in if isinstance(ftp_in, dict) else {}
    # Test what is typed in the form, with the server password from .env.
    ftp_cfg = {k: v for k, v in ftp_in.items() if k != "password"}
    ftp_cfg["password"] = backup_engine.load_config()["ftp"].get("password", "")
    result = backup_scheduler.test_connection(ftp_cfg)
    return jsonify(result)


# ── Scheduled jobs — CRUD ─────────────────────────────────────────────────────


@bp.get("/admin/api/backup/jobs")
@_admin_required
def backup_list_jobs():
    return jsonify(backup_scheduler.get_all_jobs())


@bp.post("/admin/api/backup/jobs")
@_admin_required
def backup_create_job():
    data = request.get_json(force=True) or {}
    try:
        job = backup_scheduler.create_job(data)
    except (ValueError, KeyError) as exc:
        return jsonify({"error": public_message(exc)}), 400
    return jsonify(job), 201


@bp.put("/admin/api/backup/jobs/<job_id>")
@_admin_required
def backup_update_job(job_id: str):
    data = request.get_json(force=True) or {}
    try:
        job = backup_scheduler.update_job(job_id, data)
    except KeyError as exc:
        return jsonify({"error": public_message(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": public_message(exc)}), 400
    return jsonify(job)


@bp.delete("/admin/api/backup/jobs/<job_id>")
@_admin_required
def backup_delete_job(job_id: str):
    backup_scheduler.delete_job(job_id)
    return jsonify({"ok": True})


# ── Scheduled jobs — run + status ─────────────────────────────────────────────


@bp.post("/admin/api/backup/jobs/<job_id>/run")
@_admin_required
def backup_run_job(job_id: str):
    try:
        backup_scheduler.run_job_now(job_id)
    except KeyError as exc:
        return jsonify({"error": public_message(exc)}), 404
    return jsonify({"ok": True, "message": "Job queued"})


@bp.get("/admin/api/backup/jobs/<job_id>/status")
@_admin_required
def backup_job_status(job_id: str):
    try:
        status = backup_scheduler.get_job_status(job_id)
    except KeyError as exc:
        return jsonify({"error": public_message(exc)}), 404
    return jsonify(status)
