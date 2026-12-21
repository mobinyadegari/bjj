"""اعتبارسنجی سمت سرور (هم‌راستا با AppValidators اپ)."""
import re

from .security import digits_to_en

_NAME_RX = re.compile(r"^[\u0600-\u06FF\u200Ca-zA-Z\s\-]+$")
_HAS_DIGIT_RX = re.compile(r"[0-9\u06F0-\u06F9\u0660-\u0669]")
_EMAIL_RX = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")

BELTS = {"white": (0, 4), "blue": (0, 4), "purple": (0, 4), "brown": (0, 4),
         "black": (0, 6), "coral": (7, 8), "red": (9, 10)}
ROLES = {"member", "admin", "superAdmin"}
STYLES = {"gi", "nogi", "both"}
AWARD_TYPES = {"gold", "silver", "bronze", "rank", "certificate"}


def validate_name(raw: str, label: str) -> str | None:
    s = (raw or "").strip()
    if not s:
        return f"{label} را وارد کنید."
    if len(s) < 2:
        return f"{label} باید حداقل ۲ حرف باشد."
    if _HAS_DIGIT_RX.search(s):
        return f"{label} نباید عدد داشته باشد."
    if not _NAME_RX.match(s):
        return f"{label} فقط باید شامل حروف فارسی یا انگلیسی باشد."
    return None


def validate_national_id(raw: str, required: bool = True) -> str | None:
    s = digits_to_en((raw or "").strip())
    if not s:
        return "کد ملی را وارد کنید." if required else None
    if not re.fullmatch(r"\d{10}", s):
        return "کد ملی باید دقیقاً ۱۰ رقم عددی باشد."
    if re.fullmatch(r"(\d)\1{9}", s):
        return "کد ملی نامعتبر است."
    total = sum(int(s[i]) * (10 - i) for i in range(9))
    rem = total % 11
    check = int(s[9])
    if not ((rem < 2 and check == rem) or (rem >= 2 and check == 11 - rem)):
        return "کد ملی واردشده معتبر نیست."
    return None


def validate_email(raw: str, required: bool = True) -> str | None:
    s = (raw or "").strip()
    if not s:
        return "ایمیل را وارد کنید." if required else None
    if " " in s or ".." in s or not _EMAIL_RX.match(s):
        return "فرمت ایمیل معتبر نیست (مثلاً user@gmail.com)."
    return None


def validate_password(raw: str, required: bool = True) -> str | None:
    if not raw:
        return "رمز عبور را وارد کنید." if required else None
    if len((raw or "").strip()) < 6:
        return "رمز عبور باید حداقل ۶ کاراکتر باشد."
    if len(raw) > 128:
        return "رمز عبور خیلی طولانی است."
    return None


def clamp_stripes(belt_key: str, stripes: int) -> int:
    lo, hi = BELTS.get(belt_key, (0, 4))
    return max(lo, min(hi, int(stripes)))
