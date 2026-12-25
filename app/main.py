import logging
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select

from . import config
from .db import Base, SessionLocal, engine
from .models import User
from .routes_auth import new_user_id, router as auth_router
from .routes_content import router as content_router
from .routes_media import router as media_router
from .routes_sync import router as sync_router
from .routes_users import router as users_router
from .security import hash_password, norm

log = logging.getLogger("academy")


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
        log.warning("ادمین پلاس اولیه ساخته شد: ایمیل=%s رمز=%s (بعد از اولین ورود رمز را عوض کنید)", email, password if generated else "(از BOOTSTRAP_ADMIN_PASSWORD)")
        print(f"\n=== ادمین پلاس اولیه ===\nایمیل: {email}\nرمز: {password if generated else '(از BOOTSTRAP_ADMIN_PASSWORD)'}\n", flush=True)


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(engine)
    bootstrap_admin()
    yield


app = FastAPI(title="Iran Jiu-Jitsu Academy API", version="1.0.0", lifespan=lifespan)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(content_router)
app.include_router(media_router)
app.include_router(sync_router)


@app.exception_handler(RequestValidationError)
async def _validation_handler(_: Request, exc: RequestValidationError):
    # اپ فقط یک متن فارسی ساده نشان می‌دهد
    return JSONResponse(status_code=422, content={"detail": "اطلاعات ارسالی نامعتبر است."})


@app.get("/api/health")
def health():
    return {"ok": True}
