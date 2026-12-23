"""تنظیمات برنامه؛ همه‌چیز از متغیرهای محیطی خوانده می‌شود."""
import os
import secrets
from pathlib import Path

DATA_DIR = Path(os.getenv("DATA_DIR", "./data")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)


def _database_url(raw: str) -> str:
    """آدرس PostgreSQL را برای درایور psycopg 3 یکدست می‌کند (Railway: postgres:// یا postgresql://)."""
    for prefix in ("postgres://", "postgresql://"):
        if raw.startswith(prefix):
            return "postgresql+psycopg://" + raw[len(prefix) :]
    return raw


# در تولید DATABASE_URL (PostgreSQL) را تنظیم کنید؛ SQLite فقط جایگزین محلی است.
DATABASE_URL = _database_url(os.getenv("DATABASE_URL", "").strip() or f"sqlite:///{DATA_DIR / 'academy.db'}")


def _load_secret() -> str:
    env = os.getenv("SECRET_KEY", "").strip()
    if env:
        return env
    path = DATA_DIR / "secret.key"
    if path.exists():
        return path.read_text().strip()
    value = secrets.token_urlsafe(48)
    path.write_text(value)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


SECRET_KEY = _load_secret()
TOKEN_DAYS = int(os.getenv("TOKEN_DAYS", "30"))

BOOTSTRAP_NAME = os.getenv("BOOTSTRAP_ADMIN_NAME", "مدیر آکادمی")
BOOTSTRAP_EMAIL = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@academy.local")
BOOTSTRAP_PASSWORD = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")

MAX_IMAGE_BYTES = int(os.getenv("MAX_IMAGE_BYTES", str(2_500_000)))
MAX_CONTENT_BYTES = 64_000

LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "8"))
LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "900"))

# دامنه‌های مجاز برای وب‌اپلیکیشن (با کاما جدا شوند؛ پیش‌فرض * برای شروع راحت)
_cors_raw = os.getenv("CORS_ORIGINS", "*").strip()
CORS_ORIGINS = [o.strip() for o in _cors_raw.split(",") if o.strip()] or ["*"]
