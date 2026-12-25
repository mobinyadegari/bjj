from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from .db import get_db
from .models import User
from .security import decode_token

STAFF = {"admin", "superAdmin"}
_PRESENCE_THROTTLE_SECONDS = 15

ALL_KEYS = [
    "canAddUser", "canToggleActive", "canPostContent", "canManageUsers",
    "canManageBelts", "canAwardItems", "canGivePoints",
]
DEFAULT_ADMIN_KEYS = ["canAddUser", "canToggleActive", "canPostContent"]


def admin_permissions(user: User) -> list[str]:
    """دسترسی‌های مؤثر کاربر."""
    if user.role == "superAdmin":
        return list(ALL_KEYS)
    if user.role != "admin":
        return []
    return list(user.admin_permissions or DEFAULT_ADMIN_KEYS)


def has_permission(user: User, key: str) -> bool:
    return key in admin_permissions(user)


def require_permission(key: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user, key):
            raise HTTPException(403, "دسترسی کافی ندارید.")
        return user

    return dependency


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

    now = datetime.now(timezone.utc)
    last = user.last_seen_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or (now - last).total_seconds() >= _PRESENCE_THROTTLE_SECONDS:
        user.last_seen_at = now
        db.commit()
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
