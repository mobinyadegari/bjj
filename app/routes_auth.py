import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import validators as v
from .audit import client_ip, log_action
from .db import get_db
from .deps import get_current_user
from .models import User
from .security import (
    create_token,
    hash_password,
    limiter,
    norm,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def new_user_id() -> str:
    return secrets.token_hex(8)


class RegisterBody(BaseModel):
    email: str = Field(max_length=254)
    firstName: str = Field(max_length=100)
    lastName: str = Field(max_length=100)
    nationalId: str = Field(max_length=20)
    password: str = Field(max_length=200)


class LoginBody(BaseModel):
    identifier: str = Field(max_length=254)
    password: str = Field(max_length=200)


class PasswordBody(BaseModel):
    oldPassword: str = Field(max_length=200)
    newPassword: str = Field(max_length=200)


def _client_key(request: Request, identifier: str) -> str:
    ip = client_ip(request) or "?"
    return f"{ip}|{norm(identifier)}"


@router.post("/register", status_code=201)
def register(body: RegisterBody, request: Request, db: Session = Depends(get_db)):
    err = (
        v.validate_name(body.firstName, "نام")
        or v.validate_name(body.lastName, "نام خانوادگی")
        or v.validate_national_id(body.nationalId)
        or v.validate_email(body.email)
        or v.validate_password(body.password)
    )
    if err:
        raise HTTPException(422, err)

    email = norm(body.email)
    nid = norm(body.nationalId)
    exists = db.scalar(select(User.id).where(or_(User.email == email, User.national_id == nid)))
    if exists:
        raise HTTPException(409, "حسابی با این ایمیل یا کد ملی قبلاً ثبت شده است.")

    first, last = body.firstName.strip(), body.lastName.strip()
    full = f"{first} {last}".strip()
    user = User(
        id=new_user_id(),
        full_name=full,
        name_norm=norm(full),
        first_name=first,
        last_name=last,
        email=email,
        national_id=nid,
        password_hash=hash_password(body.password),
        role="member",
        is_active=False,  # منتظر تأیید ادمین
    )
    db.add(user)
    try:
        db.flush()
        log_action(db, "auth.register", request=request, actor=user, target_id=user.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "حسابی با این ایمیل یا کد ملی قبلاً ثبت شده است.")
    return {"token": create_token(user.id, user.pw_version), "userId": user.id}


@router.post("/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)):
    key = _client_key(request, body.identifier)
    if limiter.blocked(key):
        raise HTTPException(429, "تلاش‌های ناموفق زیاد بود؛ چند دقیقه بعد دوباره امتحان کنید.")

    ident = norm(body.identifier)
    if not ident:
        raise HTTPException(401, "کاربری با این مشخصات پیدا نشد. لطفاً ابتدا ثبت‌نام کنید.")

    # ایمیل/کدملی یکتا هستند و اولویت دارند؛ نام کامل ممکن است تکراری باشد
    primary = list(db.scalars(select(User).where(or_(User.email == ident, User.national_id == ident))))
    by_name = [
        u for u in db.scalars(select(User).where(User.name_norm == ident))
        if u.id not in {p.id for p in primary}
    ]
    candidates = primary + by_name
    if not candidates:
        limiter.fail(key)
        log_action(db, "auth.login_fail", request=request, details={"reason": "not_found"}, commit=True)
        raise HTTPException(401, "کاربری با این مشخصات پیدا نشد. لطفاً ابتدا ثبت‌نام کنید.")

    match = next((u for u in candidates if verify_password(body.password, u.password_hash)), None)
    if match is None:
        limiter.fail(key)
        log_action(
            db,
            "auth.login_fail",
            request=request,
            target_id=candidates[0].id,
            details={"reason": "bad_password"},
            commit=True,
        )
        raise HTTPException(401, "رمز عبور اشتباه است.")

    limiter.reset(key)
    log_action(db, "auth.login_ok", request=request, actor=match, target_id=match.id, commit=True)
    return {"token": create_token(match.id, match.pw_version), "userId": match.id}


@router.post("/password")
def change_password(
    body: PasswordBody,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(body.oldPassword, user.password_hash):
        raise HTTPException(400, "رمز فعلی اشتباه است.")
    err = v.validate_password(body.newPassword)
    if err:
        raise HTTPException(422, err)
    user.password_hash = hash_password(body.newPassword)
    user.pw_version += 1  # توکن‌های قبلی باطل می‌شوند
    log_action(db, "auth.password_change", request=request, actor=user, target_id=user.id)
    db.commit()
    return {"token": create_token(user.id, user.pw_version)}
