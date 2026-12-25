from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from .db import get_db
from .models import User
from .security import decode_token

STAFF = {"admin", "superAdmin"}


def get_current_user(
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> User:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "نشست شما منقضی شده است؛ دوباره وارد شوید.")
    data = decode_token(authorization[7:].strip())
    if not data:
        raise HTTPException(401, "نشست شما منقضی شده است؛ دوباره وارد شوید.")
    user = db.get(User, str(data.get("sub", "")))
    if user is None or user.pw_version != data.get("pv"):
        raise HTTPException(401, "نشست شما منقضی شده است؛ دوباره وارد شوید.")
    return user


def require_staff(user: User = Depends(get_current_user)) -> User:
    if user.role not in STAFF:
        raise HTTPException(403, "دسترسی کافی ندارید.")
    return user


def require_super(user: User = Depends(get_current_user)) -> User:
    if user.role != "superAdmin":
        raise HTTPException(403, "فقط ادمین پلاس به این بخش دسترسی دارد.")
    return user


def can_view_content(user: User) -> bool:
    """شاگرد غیرفعال فقط رتبه‌بندی و برنامه را می‌بیند."""
    return user.role != "member" or user.is_active


def can_create_education(user: User) -> bool:
    """ادمین، ادمین پلاس، استاد (تیک طلایی) و دستیار استاد."""
    return user.role in STAFF or bool(user.gold_tick) or bool(user.assistant_tick)


def can_manage_education_item(user: User, data: dict) -> bool:
    """ادمین‌ها همه را مدیریت می‌کنند؛ استاد/دستیار فقط محتوای خودشان را."""
    if user.role in STAFF:
        return True
    if not (user.gold_tick or user.assistant_tick):
        return False
    author_id = str(data.get("authorId") or "").strip()
    if author_id:
        return author_id == user.id
    author_name = str(data.get("authorName") or "").strip()
    return bool(author_name) and author_name == (user.full_name or "").strip()