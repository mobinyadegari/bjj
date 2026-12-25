from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .deps import can_view_content, get_current_user
from .models import Content, User, UserImage
from .routes_users import can_view_image
from .serializers import can_see_user, user_dict

router = APIRouter(prefix="/api", tags=["sync"])


def _created_key(c: Content) -> str:
    return str(c.data.get("createdAt") or c.created_at.isoformat())


@router.get("/sync")
def sync(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """یک اسنپ‌شات کامل از هر چیزی که این کاربر مجاز به دیدنش است."""
    rows = list(db.scalars(select(Content)))

    # اطلاعیه‌هایی که چند روز از انقضایشان گذشته پاک می‌شوند (زمان‌ها در اپ بدون منطقه‌ی زمانی‌اند)
    stale = (datetime.now(timezone.utc) - timedelta(days=3)).replace(tzinfo=None)
    kept: list[Content] = []
    purged = False
    for r in rows:
        if r.kind == "messages":
            try:
                if datetime.fromisoformat(str(r.data.get("expiresAt"))).replace(tzinfo=None) < stale:
                    db.delete(r)
                    purged = True
                    continue
            except ValueError:
                pass
        kept.append(r)
    if purged:
        db.commit()

    def of(kind: str) -> list[Content]:
        return [r for r in kept if r.kind == kind]

    content_ok = can_view_content(user)
    links = next((r.data for r in of("links")), {})
    video = next((r.data for r in of("video")), None)

    all_users = list(db.scalars(select(User).order_by(User.created_at)))
    visible = [u for u in all_users if can_see_user(user, u)]

    images: dict[str, dict[str, int]] = {}
    for img in db.scalars(select(UserImage)):
        target = next((u for u in visible if u.id == img.user_id), None)
        if target is not None and can_view_image(user, target, img.kind):
            images.setdefault(img.user_id, {})[img.kind] = img.version

    snapshot = {
        "users": [user_dict(u, user) for u in visible],
        "branches": [r.data for r in sorted(of("branches"), key=lambda r: r.created_at)],
        "sessions": [r.data for r in sorted(of("sessions"), key=lambda r: r.created_at)],
        "dayNotes": [r.data for r in sorted(of("daynotes"), key=lambda r: r.created_at)],
        "links": links,
        "messages": [r.data for r in sorted(of("messages"), key=_created_key, reverse=True)] if content_ok else [],
        "education": [
            r.data
            for r in sorted(of("education"), key=_created_key, reverse=True)
            if (
                not r.data.get("isDraft")
                or user.role in {"admin", "superAdmin"}
                or str(r.data.get("authorId") or "") == user.id
                or (
                    not str(r.data.get("authorId") or "").strip()
                    and str(r.data.get("authorName") or "").strip() == (user.full_name or "").strip()
                )
            )
        ] if content_ok else [],
        "video": video if content_ok else None,
    }
    return {
        "me": user.id,
        "serverTime": datetime.now(timezone.utc).isoformat(),
        "snapshot": snapshot,
        "images": images,
    }
