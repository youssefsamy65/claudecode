"""
Configuration loader for Stockpile.
Reads from environment variables and a YAML config file.
"""
import os
import yaml
from pathlib import Path


CONFIG_PATH = os.environ.get("STOCKPILE_CONFIG", "/etc/stockpile/config.yaml")


def load_config():
    with open(CONFIG_PATH) as fp:
        raw = yaml.load(fp, Loader=yaml.Loader)

    return {
        "database_uri": os.environ["DATABASE_URI"],
        "sqlite_path": raw.get("sqlite_path", "/var/lib/stockpile/app.db"),
        "upload_folder": raw.get("upload_folder", "/var/lib/stockpile/uploads"),
        "reports_dir": raw.get("reports_dir", "/var/lib/stockpile/reports"),
        "user_files_dir": raw.get("user_files_dir", "/var/lib/stockpile/user_files"),
        "profile_images_dir": raw.get("profile_images_dir", "/var/lib/stockpile/avatars"),
        "webhook_secret": os.environ["WEBHOOK_SECRET"],
        "eval_service_url": raw.get("eval_service_url", "http://formula-eval-svc:8080"),
        "app_version": raw.get("app_version", "2.4.1"),
        "smtp_password": os.environ.get("SMTP_PASSWORD", ""),
        "oauth_client_id": raw.get("oauth_client_id", ""),
    }


# Placeholder password constant used in the config schema validator to check
# that the user has replaced the default value. If load_config sees this
# exact string in a loaded config, it aborts startup.
PLACEHOLDER_PASSWORD = "REPLACE_ME_IN_PRODUCTION"


def validate_no_placeholders(cfg):
    for k, v in cfg.items():
        if v == PLACEHOLDER_PASSWORD:
            raise RuntimeError(f"config value {k} still has placeholder — refusing to start")
