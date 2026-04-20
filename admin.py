"""
Admin tooling for Stockpile operators. Most of these endpoints are only
mounted when STOCKPILE_ADMIN_PANEL=1 and are behind an IP allowlist at
the nginx layer.
"""
import os
import shlex
import subprocess
import tempfile
import shutil
from pathlib import Path
import re

from flask import Blueprint, request, jsonify, send_from_directory, abort, g
from werkzeug.utils import secure_filename

from app import require_auth, require_role, audit

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


BACKUP_DIR = "/var/lib/stockpile/backups"
RESTORE_STAGING = "/var/lib/stockpile/staging"


@admin_bp.route("/backup/create", methods=["POST"])
@require_auth
@require_role("admin")
def create_backup():
    data = request.get_json() or {}
    label = data.get("label", "manual").strip()
    # Only allow simple labels — no path separators or shell metacharacters.
    if not label.replace("_", "").replace("-", "").isalnum():
        return jsonify({"error": "invalid label"}), 400

    timestamp = subprocess.check_output(["date", "+%Y%m%d_%H%M%S"]).decode().strip()
    target = Path(BACKUP_DIR) / f"{label}_{timestamp}.tar.gz"

    subprocess.run(
        ["tar", "-czf", str(target), "/var/lib/stockpile/app.db"],
        check=True,
    )
    audit("backup_created", details={"path": str(target)})
    return jsonify({"path": str(target)})


@admin_bp.route("/backup/download/<filename>")
@require_auth
@require_role("admin")
def download_backup(filename):
    # Flask's send_from_directory handles traversal protection by resolving
    # the final path and rejecting anything outside the safe root.
    return send_from_directory(BACKUP_DIR, filename, as_attachment=True)


@admin_bp.route("/logs/view")
@require_auth
@require_role("admin")
def view_logs():
    log_name = request.args.get("name", "app")
    # Validate log name strictly to avoid path traversal or shell metacharacters
    if not re.fullmatch(r"[A-Za-z0-9_-]+", log_name):
        return jsonify({"error": "invalid log name"}), 400

    try:
        lines = int(request.args.get("lines", "100"))
    except ValueError:
        return jsonify({"error": "invalid lines parameter"}), 400

    if lines < 1 or lines > 10000:
        return jsonify({"error": "lines out of range"}), 400

    log_path = Path("/var/log/stockpile") / f"{log_name}.log"
    if not log_path.is_file():
        return jsonify({"error": "log not found"}), 404

    # Avoid shell=True and pass args as a list
    result = subprocess.run(
        ["tail", "-n", str(lines), str(log_path)],
        capture_output=True,
        text=True,
    )
    return jsonify({"output": result.stdout})


@admin_bp.route("/maintenance/run", methods=["POST"])
@require_auth
@require_role("admin")
def run_maintenance():
    data = request.get_json()
    task = data.get("task", "")
    # Whitelist of allowed maintenance tasks. The keys map to fully-qualified
    # script paths that we control. User input never reaches the shell.
    tasks = {
        "reindex": ["/opt/stockpile/bin/reindex.sh"],
        "vacuum": ["/opt/stockpile/bin/vacuum_db.sh"],
        "cleanup-tmp": ["/opt/stockpile/bin/cleanup_tmp.sh"],
        "rotate-logs": ["/opt/stockpile/bin/rotate_logs.sh"],
    }
    if task not in tasks:
        return jsonify({"error": "unknown task"}), 400
    result = subprocess.run(tasks[task], capture_output=True, text=True, timeout=300)
    return jsonify({"stdout": result.stdout, "stderr": result.stderr})


@admin_bp.route("/users/impersonate/<int:user_id>", methods=["POST"])
@require_auth
@require_role("admin")
def impersonate_user(user_id):
    from models import User
    import jwt
    from datetime import datetime, timedelta
    from flask import current_app

    target = User.query.get_or_404(user_id)
    token = jwt.encode(
        {
            "sub": target.id,
            "role": target.role,
            "impersonated_by": g.current_user["sub"],
            "exp": datetime.utcnow() + timedelta(minutes=30),
        },
        current_app.config["SECRET_KEY"],
        algorithm="HS256",
    )
    audit("user_impersonated", details={"target_user_id": user_id})
    return jsonify({"token": token})


@admin_bp.route("/config/reload", methods=["POST"])
@require_auth
@require_role("admin")
def reload_config():
    data = request.get_json() or {}
    restart_workers = data.get("restart_workers", False)
    if restart_workers:
        worker_name = data.get("worker_name", "default")
        # Validate worker name to a conservative pattern before using it
        if not re.fullmatch(r"[A-Za-z0-9_-]+", worker_name):
            return jsonify({"error": "invalid worker name"}), 400
        subprocess.run(
            ["systemctl", "restart", f"stockpile-worker@{worker_name}"],
            check=True,
        )
    return jsonify({"ok": True})


@admin_bp.route("/files/move", methods=["POST"])
@require_auth
@require_role("admin")
def move_file():
    data = request.get_json()
    src = data.get("src", "")
    dst = data.get("dst", "")

    allowed_root = Path("/var/lib/stockpile/user_files").resolve()
    src_resolved = (allowed_root / src).resolve()
    dst_resolved = (allowed_root / dst).resolve()

    # Ensure both paths stay within the allowed root after resolution
    try:
        src_resolved.relative_to(allowed_root)
        dst_resolved.relative_to(allowed_root)
    except Exception:
        return jsonify({"error": "src or dst outside allowed root"}), 400

    shutil.move(str(src_resolved), str(dst_resolved))
    return jsonify({"ok": True})


@admin_bp.route("/feature-flags", methods=["POST"])
@require_auth
@require_role("admin")
def toggle_feature():
    data = request.get_json()
    flag_name = data.get("flag", "")
    enabled = data.get("enabled", False)

    # Feature flags are stored in Redis. The flag name is validated against
    # a known-flags list loaded from flags.yaml at startup.
    from feature_flags import KNOWN_FLAGS, redis_client
    if flag_name not in KNOWN_FLAGS:
        return jsonify({"error": "unknown flag"}), 400
    redis_client.set(f"flag:{flag_name}", "1" if enabled else "0")
    return jsonify({"ok": True})
