"""Application configuration for Сілтеме Қалқаны (Link Shield)."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = Path(os.getenv("ARTIFACTS_DIR", str(BASE_DIR / "artifacts")))
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))

# Ensure local SQLite data directory exists when using default SQLite path
DATA_DIR.mkdir(parents=True, exist_ok=True)


def get_database_url() -> str:
    """Resolve database URL for SQLite locally or PostgreSQL/persistent SQLite in production."""
    raw = os.getenv("DATABASE_URL", "").strip()
    if raw.lower().startswith("psql "):
        raw = raw[5:].strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        raw = raw[1:-1].strip()
    if not raw:
        sqlite_path = DATA_DIR / "silteme_qalqany.db"
        return f"sqlite:///{sqlite_path.as_posix()}"
    # Normalize legacy postgres:// scheme used by some PaaS hosts
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]
    return raw


DATABASE_URL = get_database_url()
SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "silteme_qalqany_sid")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "auto").lower()  # "true", "false", or "auto"
MAX_EML_UPLOAD_BYTES = int(os.getenv("MAX_EML_UPLOAD_BYTES", str(2 * 1024 * 1024)))  # 2 MB
MAX_URL_LENGTH = 2048
MAX_URLS_PER_BATCH = 50
APP_TITLE = "Сілтеме Қалқаны"
THESIS_TITLE = (
    "Жасанды интеллект технологиялары негізінде фишингтік веб-сайттарды "
    "анықтау және ақпараттық қауіпсіздікті қамтамасыз ету жүйесін әзірлеу"
)
