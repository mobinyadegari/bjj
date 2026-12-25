import json
import logging
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect, select, text

from . import config
from .audit import client_ip
from .db import Base, SessionLocal, engine
from .models import User
from .routes_attendance import router as attendance_router
from .routes_audit import router as audit_router
from .routes_auth import new_user_id, router as auth_router
from .routes_content import router as content_router
from .routes_sync import router as sync_router
from .routes_users import router as users_router
from .security import hash_password, norm
from .sqlite_import import import_sqlite, log_row_counts

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("academy")
http_log = logging.getLogger("bjj.http")


def _ensure_user_columns() -> None:
    """افزودن ایمن ستون‌های جدید به جدول users در دیتابیس‌های قبلی (SQLite / PostgreSQL)."""
    insp = inspect(engine)
    if "users" not in insp.get_table_names():
        return
    existing = {col["name"] for col in insp.get_columns("users")}
    additions = {
        "bio": "TEXT DEFAULT ''",
        "gi_color": "VARCHAR(40) DEFAULT ''",
        "nogi_color": "VARCHAR(40) DEFAULT ''",
        "is_injured": "BOOLEAN DEFAULT FALSE",
        "hide_from_ranking": "BOOLEAN DEFAULT FALSE",
        "last_seen_at": "TIMESTAMP",
        "age": "INTEGER",
        "phone": "VARCHAR(40) DEFAULT ''",
        "onboarding_done": "BOOLEAN DEFAULT FALSE",
        "admin_permissions": "JSON",
    }
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_permissions JSONB"))
            existing.add("admin_permissions")
        for col, ddl in additions.items():
            if col not in existing:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {col} {ddl}"))



def _ensure_award_columns() -> None:
    """افزودن ایمن ستون image_b64 به جدول awards در دیتابیس‌های قبلی."""
    insp = inspect(engine)
    if "awards" not in insp.get_table_names():
        return
    existing = {col["name"] for col in insp.get_columns("awards")}
    if "image_b64" not in existing:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE awards ADD COLUMN image_b64 TEXT DEFAULT ''"))


def bootstrap_admin() -> None:
    """اگر هیچ ادمین پلاسی وجود نداشت، یکی می‌سازد (فقط بار اول)."""
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.role == "superAdmin")):
            return
        password = config.BOOTSTRAP_PASSWORD
        generated = not password
        if generated:
            password = secrets.token_urlsafe(9)
        email = norm(config.BOOTSTRAP_EMAIL)
        db.add(
            User(
                id=new_user_id(),
                full_name=config.BOOTSTRAP_NAME,
                name_norm=norm(config.BOOTSTRAP_NAME),
                first_name=config.BOOTSTRAP_NAME,
                email=email,
                password_hash=hash_password(password),
                group_name="مدیریت",
                belt_key="black",
                stripes=3,
                role="superAdmin",
                is_active=True,
                gold_tick=True,
            )
        )
        db.commit()
        log.warning(
            "ادمین پلاس اولیه ساخته شد: ایمیل=%s رمز=%s (بعد از اولین ورود رمز را عوض کنید)",
            email,
            password if generated else "(از BOOTSTRAP_ADMIN_PASSWORD)",
        )
        print(
            f"\n=== ادمین پلاس اولیه ===\nایمیل: {email}\nرمز: {password if generated else '(از BOOTSTRAP_ADMIN_PASSWORD)'}\n",
            flush=True,
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(engine)
    _ensure_user_columns()
    _ensure_award_columns()
    import_sqlite(engine)  # قبل از ساخت ادمین اولیه
    bootstrap_admin()
    log_row_counts(engine)
    yield


app = FastAPI(title="Iran Jiu-Jitsu Academy API", version="1.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(content_router)
app.include_router(sync_router)
app.include_router(attendance_router)
app.include_router(audit_router)


@app.middleware("http")
async def _request_logger(request: Request, call_next):
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        ms = round((time.perf_counter() - start) * 1000, 1)
        http_log.exception(
            json.dumps(
                {
                    "event": "http_error",
                    "method": request.method,
                    "path": request.url.path,
                    "status": 500,
                    "ms": ms,
                    "ip": client_ip(request),
                },
                ensure_ascii=False,
            )
        )
        raise
    ms = round((time.perf_counter() - start) * 1000, 1)
    if request.url.path != "/api/health":
        http_log.info(
            json.dumps(
                {
                    "event": "http",
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "ms": ms,
                    "ip": client_ip(request),
                },
                ensure_ascii=False,
            )
        )
    return response


@app.exception_handler(RequestValidationError)
async def _validation_handler(_: Request, exc: RequestValidationError):
    # اپ فقط یک متن فارسی ساده نشان می‌دهد
    return JSONResponse(status_code=422, content={"detail": "اطلاعات ارسالی نامعتبر است."})


@app.get("/api/health")
def health():
    return {"ok": True}
