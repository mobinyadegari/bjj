"""تبدیل مدل‌ها به همان JSON‌ای که اپ موبایل (AppStore) ذخیره و لود می‌کند."""
from datetime import datetime, timezone

from .deps import STAFF, admin_permissions
from .models import User

_ONLINE_WINDOW_SECONDS = 45


def _is_online(last_seen: datetime | None) -> bool:
    if last_seen is None:
        return False
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - last_seen).total_seconds() <= _ONLINE_WINDOW_SECONDS


def user_dict(u: User, viewer: User) -> dict:
    staff = viewer.role in STAFF
    full = staff or viewer.id == u.id
    branch_ids = list(u.branch_ids or [])
    last_seen = u.last_seen_at
    if last_seen is not None and last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return {
        "id": u.id,
        "fullName": u.full_name,
        "firstName": u.first_name,
        "lastName": u.last_name,
        "email": (u.email or "") if full else "",
        "nationalId": (u.national_id or "") if full else "",
        "age": u.age,
        "phone": (u.phone or "") if full else "",
        "onboardingDone": bool(u.onboarding_done),
        "password": "",  # هرگز رمز یا هش به کلاینت نمی‌رود
        "group": u.group_name,
        "beltKey": u.belt_key,
        "stripes": u.stripes,
        "role": u.role,
        "adminPermissions": admin_permissions(u),
        "isActive": u.is_active,
        "points": u.points,
        "trainingStyle": u.training_style,
        "branchId": branch_ids[0] if branch_ids else "",
        "branchIds": branch_ids,
        "bio": u.bio or "",
        "giColor": u.gi_color or "",
        "nogiColor": u.nogi_color or "",
        "hasGreenTick": u.is_active,
        "hasBlueTick": u.role in STAFF,
        "hasGoldTick": u.gold_tick,
        "hasAssistantTick": u.assistant_tick,
        "isInjured": bool(u.is_injured),
        "hideFromRanking": bool(u.hide_from_ranking),
        "isOnline": _is_online(u.last_seen_at),
        "lastSeenAt": last_seen.isoformat() if last_seen else None,
        "awards": [
            {"id": a.id, "title": a.title, "date": a.date,
             "description": a.description, "type": a.type,
             "imageBase64": a.image_b64 or ""}
            for a in u.awards
        ],
        "competitions": [
            {"id": c.id, "title": c.title, "type": c.comp_type,
             "date": c.date, "result": c.result, "description": c.description}
            for c in u.competitions
        ],
        "beltHistory": [
            {"id": h.id, "beltKey": h.belt_key, "stripes": h.stripes,
             "awardedBy": h.awarded_by, "date": h.date, "note": h.note}
            for h in u.belt_history
        ],
        "pointLogs": (
            [{"amount": l.amount, "reason": l.reason, "date": l.date} for l in u.point_logs]
            if full
            else []
        ),
    }


def can_see_user(viewer: User, target: User) -> bool:
    """شاگرد فقط خودش و شاگردان فعال را می‌بیند؛ ثبت‌نامیِ در انتظار تأیید فقط برای ادمین‌ها."""
    if viewer.role in STAFF or viewer.id == target.id:
        return True
    return target.is_active
