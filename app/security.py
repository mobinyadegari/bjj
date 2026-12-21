import re
import time
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config

_ph = PasswordHasher()
_FA = "۰۱۲۳۴۵۶۷۸۹"
_AR = "٠١٢٣٤٥٦٧٨٩"
_DIGITS = {ord(c): str(i) for i, c in enumerate(_FA)} | {ord(c): str(i) for i, c in enumerate(_AR)}


def digits_to_en(s: str) -> str:
    return (s or "").translate(_DIGITS)


def norm(s: str) -> str:
    """همان نرمال‌سازی کلاینت: ارقام، ی/ک عربی، نیم‌فاصله، فاصله‌ها، حروف کوچک."""
    out = digits_to_en((s or "").strip())
    out = out.replace("ي", "ی").replace("ك", "ک").replace("\u200c", " ")
    out = re.sub(r"\s+", " ", out)
    return out.lower()


def hash_password(password: str) -> str:
    return _ph.hash(digits_to_en(password.strip()))


def verify_password(password: str, hashed: str) -> bool:
    if not hashed:
        return False
    try:
        return _ph.verify(hashed, digits_to_en((password or "").strip()))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_token(user_id: str, pw_version: int) -> str:
    exp = datetime.now(timezone.utc) + timedelta(days=config.TOKEN_DAYS)
    return jwt.encode(
        {"sub": user_id, "pv": pw_version, "exp": exp},
        config.SECRET_KEY,
        algorithm="HS256",
    )


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


class LoginLimiter:
    """محدودیت ساده‌ی تلاش ناموفق ورود (در حافظه؛ برای یک پردازه کافی است)."""

    def __init__(self) -> None:
        self._fails: dict[str, list[float]] = {}

    def _prune(self, key: str) -> list[float]:
        cutoff = time.time() - config.LOGIN_WINDOW_SECONDS
        items = [t for t in self._fails.get(key, []) if t > cutoff]
        if items:
            self._fails[key] = items
        else:
            self._fails.pop(key, None)
        return items

    def blocked(self, key: str) -> bool:
        return len(self._prune(key)) >= config.LOGIN_MAX_FAILURES

    def fail(self, key: str) -> None:
        if len(self._fails) > 10_000:
            cutoff = time.time() - config.LOGIN_WINDOW_SECONDS
            self._fails = {
                k: v for k, v in self._fails.items()
                if (kept := [t for t in v if t > cutoff])
            }
        self._prune(key)
        self._fails.setdefault(key, []).append(time.time())

    def reset(self, key: str) -> None:
        self._fails.pop(key, None)

    def clear(self) -> None:
        self._fails.clear()


limiter = LoginLimiter()
