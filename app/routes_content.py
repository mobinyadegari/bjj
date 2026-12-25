import re
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from . import validators as v
from .db import get_db
from .deps import (
    STAFF,
    can_create_education,
    can_manage_education_item,
    can_view_content,
    get_current_user,
    require_super,
)
from .models import Content, User

router = APIRouter(prefix="/api/content", tags=["content"])

_DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# کلیدهای مجاز هر نوع (هر چیز دیگر دور ریخته می‌شود) + کلیدهای اجباری
SPEC: dict[str, tuple[set[str], set[str]]] = {
    "branches": ({"id", "name", "address", "locationUrl"}, {"id", "name"}),
    "sessions": ({"id", "branchId", "weekday", "startTime", "endTime", "style", "group", "dateKey"},
                 {"id", "weekday", "startTime", "endTime"}),
    "daynotes": ({"id", "dateKey", "branchId", "type", "style", "startTime", "note"},
                 {"id", "dateKey", "type"}),
    "messages": ({"id", "title", "body", "type", "authorName", "authorTitle", "authorBeltKey",
                  "authorStripes", "branchId", "style", "createdAt", "expiresAt"},
                 {"id", "type", "createdAt", "expiresAt"}),
    "education": (
        {
            "id", "type", "title", "body", "mediaUrl", "mediaUrls", "duration",
            "categories", "level",
            "authorId", "authorName", "authorRoleLabel", "authorBeltKey", "authorStripes",
            "thumbnailUrl", "isDraft", "viewsCount", "likesCount",
            "likedBy", "savedBy", "viewedBy", "comments", "createdAt",
        },
        {"id", "type", "title"},
    ),
    "links": ({"website", "instagram", "youtube", "phone", "whatsapp", "telegram", "bale"}, set()),
    "video": ({"authorName", "title", "description", "duration", "date", "videoUrl", "tags"}, {"title"}),
}
SINGLETON = {"links", "video"}
SINGLETON_ID = "main"
MAX_STR = 5000
MAX_THUMB_STR = 1_500_000


class ContentBody(BaseModel):
    data: dict


class CommentBody(BaseModel):
    text: str


def _clean_value(val, max_str: int = MAX_STR):
    if val is None or isinstance(val, (bool, int, float)):
        return val
    if isinstance(val, str):
        if len(val) > max_str:
            raise HTTPException(422, "متن ارسالی خیلی طولانی است.")
        return val
    if isinstance(val, list):
        if len(val) > 500:
            raise HTTPException(422, "لیست ارسالی خیلی بلند است.")
        out = []
        for x in val:
            if isinstance(x, (str, int, float, bool)):
                out.append(_clean_value(x, max_str=max_str))
            elif isinstance(x, dict):
                out.append({str(k): _clean_value(v2, max_str=1000) for k, v2 in x.items() if isinstance(v2, (str, int, float, bool))})
        return out
    raise HTTPException(422, "ساختار داده نامعتبر است.")


def _iso(val) -> bool:
    try:
        datetime.fromisoformat(str(val))
        return True
    except ValueError:
        return False


def _validate(db: Session, kind: str, item_id: str, raw: dict) -> dict:
    allowed, required = SPEC[kind]
    data = {}
    for k in allowed:
        if k in raw:
            limit = MAX_THUMB_STR if (kind == "education" and k == "thumbnailUrl") else MAX_STR
            data[k] = _clean_value(raw[k], max_str=limit)
    if kind not in SINGLETON:
        data["id"] = item_id
    for key in required:
        if key not in data or data[key] in (None, ""):
            raise HTTPException(422, "اطلاعات ارسالی ناقص است.")

    branch_id = data.get("branchId") or ""
    if kind in {"sessions", "daynotes"} and branch_id:
        if db.get(Content, ("branches", branch_id)) is None:
            raise HTTPException(422, "شعبه‌ی انتخاب‌شده وجود ندارد.")

    if kind == "sessions":
        if not isinstance(data["weekday"], int) or not 1 <= data["weekday"] <= 7:
            raise HTTPException(422, "روز هفته نامعتبر است.")
        if data.get("style", "both") not in v.STYLES:
            raise HTTPException(422, "نوع تمرین نامعتبر است.")
        if data.get("dateKey") and not _DATE_RX.match(str(data["dateKey"])):
            raise HTTPException(422, "تاریخ نامعتبر است.")
    elif kind == "daynotes":
        if data["type"] not in {"normal", "extra", "closed"}:
            raise HTTPException(422, "نوع یادداشت نامعتبر است.")
        if not _DATE_RX.match(str(data["dateKey"])):
            raise HTTPException(422, "تاریخ نامعتبر است.")
        if data.get("style", "both") not in v.STYLES:
            raise HTTPException(422, "نوع تمرین نامعتبر است.")
    elif kind == "messages":
        if data["type"] not in {"announcement", "note", "message"}:
            raise HTTPException(422, "نوع پیام نامعتبر است.")
        if not (_iso(data["createdAt"]) and _iso(data["expiresAt"])):
            raise HTTPException(422, "زمان پیام نامعتبر است.")
    elif kind == "education":
        if data["type"] not in {"video", "reel", "blog"}:
            raise HTTPException(422, "نوع محتوا نامعتبر است.")
        if "createdAt" in data and not _iso(data["createdAt"]):
            raise HTTPException(422, "زمان نامعتبر است.")
        thumb = str(data.get("thumbnailUrl") or "").strip()
        if thumb and not (
            thumb.startswith("data:image/")
            or thumb.startswith("http://")
            or thumb.startswith("https://")
        ):
            data["thumbnailUrl"] = ""
    return data


def _check_kind(kind: str, item_id: str) -> None:
    if kind not in SPEC:
        raise HTTPException(404, "نوع محتوا پیدا نشد.")
    if kind in SINGLETON and item_id != SINGLETON_ID:
        raise HTTPException(404, "شناسه‌ی نامعتبر؛ برای این نوع فقط «main» مجاز است.")


def _get_education_row(db: Session, item_id: str) -> Content:
    row = db.get(Content, ("education", item_id))
    if row is None:
        raise HTTPException(404, "محتوای آموزشی پیدا نشد.")
    return row


@router.put("/{kind}/{item_id}", status_code=204)
def put_content(
    kind: str, item_id: str, body: ContentBody,
    actor: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    _check_kind(kind, item_id)
    if len(item_id) > 40:
        raise HTTPException(422, "شناسه‌ی نامعتبر است.")

    row = db.get(Content, (kind, item_id))
    if kind == "education":
        if not can_create_education(actor):
            raise HTTPException(403, "دسترسی ثبت یا ویرایش محتوای آموزشی را ندارید.")
        if row is not None and not can_manage_education_item(actor, row.data):
            raise HTTPException(403, "فقط منتشرکننده یا ادمین می‌توانند این محتوا را ویرایش کنند.")
    else:
        if actor.role != "superAdmin":
            raise HTTPException(403, "فقط ادمین پلاس به این بخش دسترسی دارد.")

    data = _validate(db, kind, item_id, body.data)

    if kind == "education":
        if row is None:
            if not str(data.get("authorId") or "").strip():
                data["authorId"] = actor.id
            if not str(data.get("authorName") or "").strip():
                data["authorName"] = actor.full_name
        else:
            # حفظ مشخصات منتشرکننده اصلی و آمار تعاملات هنگام ویرایش
            for key in (
                "authorId", "authorName", "authorRoleLabel", "authorBeltKey", "authorStripes",
                "viewsCount", "likesCount", "likedBy", "savedBy", "viewedBy", "comments",
            ):
                if key in row.data and row.data[key] not in (None, ""):
                    data[key] = row.data[key]

    if row is None:
        db.add(Content(kind=kind, id=item_id, data=data))
    else:
        row.data = data
        flag_modified(row, "data")

    if kind == "daynotes":
        for other in db.scalars(select(Content).where(Content.kind == "daynotes", Content.id != item_id)):
            if other.data.get("dateKey") == data["dateKey"] and (other.data.get("branchId") or "") == (data.get("branchId") or ""):
                db.delete(other)
    db.commit()
    return Response(status_code=204)


# ---------- تعاملات واقعی آموزش: بازدید، لایک، ذخیره، کامنت ----------

@router.post("/education/{item_id}/view")
def record_education_view(
    item_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not can_view_content(actor):
        raise HTTPException(403, "حساب شما غیرفعال است.")
    row = _get_education_row(db, item_id)
    data = dict(row.data)
    viewed_by = list(data.get("viewedBy") or [])
    if actor.id not in viewed_by:
        viewed_by.append(actor.id)
        data["viewedBy"] = viewed_by
        data["viewsCount"] = max(int(data.get("viewsCount") or 0) + 1, len(viewed_by))
        row.data = data
        flag_modified(row, "data")
        db.commit()
    return {"viewsCount": int(data.get("viewsCount") or len(viewed_by))}


@router.post("/education/{item_id}/like")
def toggle_education_like(
    item_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not can_view_content(actor):
        raise HTTPException(403, "حساب شما غیرفعال است.")
    row = _get_education_row(db, item_id)
    data = dict(row.data)
    liked_by = list(data.get("likedBy") or [])
    if actor.id in liked_by:
        liked_by = [uid for uid in liked_by if uid != actor.id]
        liked = False
    else:
        liked_by.append(actor.id)
        liked = True
    data["likedBy"] = liked_by
    data["likesCount"] = len(liked_by)
    row.data = data
    flag_modified(row, "data")
    db.commit()
    return {"liked": liked, "likesCount": len(liked_by), "likedBy": liked_by}


@router.post("/education/{item_id}/save")
def toggle_education_save(
    item_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not can_view_content(actor):
        raise HTTPException(403, "حساب شما غیرفعال است.")
    row = _get_education_row(db, item_id)
    data = dict(row.data)
    saved_by = list(data.get("savedBy") or [])
    if actor.id in saved_by:
        saved_by = [uid for uid in saved_by if uid != actor.id]
        saved = False
    else:
        saved_by.append(actor.id)
        saved = True
    data["savedBy"] = saved_by
    row.data = data
    flag_modified(row, "data")
    db.commit()
    return {"saved": saved, "savedBy": saved_by}


@router.post("/education/{item_id}/comments")
def add_education_comment(
    item_id: str,
    body: CommentBody,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not can_view_content(actor):
        raise HTTPException(403, "حساب شما غیرفعال است.")
    text = (body.text or "").strip()
    if not text:
        raise HTTPException(422, "متن نظر نمی‌تواند خالی باشد.")
    if len(text) > 1000:
        raise HTTPException(422, "متن نظر خیلی طولانی است.")
    row = _get_education_row(db, item_id)
    data = dict(row.data)
    comments = list(data.get("comments") or [])
    comment = {
        "id": secrets.token_hex(8),
        "authorId": actor.id,
        "authorName": actor.full_name,
        "beltKey": actor.belt_key,
        "stripes": int(actor.stripes or 0),
        "text": text,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    }
    comments.insert(0, comment)
    data["comments"] = comments[:500]
    row.data = data
    flag_modified(row, "data")
    db.commit()
    return {"comment": comment, "commentsCount": len(data["comments"])}


@router.delete("/education/{item_id}/comments/{comment_id}")
def delete_education_comment(
    item_id: str,
    comment_id: str,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = _get_education_row(db, item_id)
    data = dict(row.data)
    comments = list(data.get("comments") or [])
    target = next((c for c in comments if str(c.get("id")) == comment_id), None)
    if target is None:
        raise HTTPException(404, "نظر پیدا نشد.")
    if actor.role not in STAFF and str(target.get("authorId") or "") != actor.id:
        raise HTTPException(403, "فقط نویسنده نظر یا ادمین می‌توانند آن را حذف کنند.")
    data["comments"] = [c for c in comments if str(c.get("id")) != comment_id]
    row.data = data
    flag_modified(row, "data")
    db.commit()
    return {"ok": True, "commentsCount": len(data["comments"])}


@router.delete("/messages", status_code=204)
def clear_messages_of_type(
    type: str = Query(..., pattern="^(announcement|note|message)$"),
    actor: User = Depends(require_super), db: Session = Depends(get_db),
):
    for row in db.scalars(select(Content).where(Content.kind == "messages")):
        if row.data.get("type") == type:
            db.delete(row)
    db.commit()
    return Response(status_code=204)


@router.delete("/{kind}/{item_id}", status_code=204)
def delete_content(
    kind: str, item_id: str,
    actor: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    _check_kind(kind, item_id)
    row = db.get(Content, (kind, item_id))

    if kind == "education":
        if not can_create_education(actor):
            raise HTTPException(403, "دسترسی حذف محتوای آموزشی را ندارید.")
        if row is not None and not can_manage_education_item(actor, row.data):
            raise HTTPException(403, "فقط منتشرکننده یا ادمین می‌توانند این محتوا را حذف کنند.")
    else:
        if actor.role != "superAdmin":
            raise HTTPException(403, "فقط ادمین پلاس به این بخش دسترسی دارد.")

    if row is not None:
        db.delete(row)
    if kind == "branches":
        for other in db.scalars(select(Content).where(Content.kind.in_(("sessions", "daynotes")))):
            if other.data.get("branchId") == item_id:
                db.delete(other)
        for u in db.scalars(select(User)):
            if item_id in (u.branch_ids or []):
                u.branch_ids = [b for b in u.branch_ids if b != item_id]
    db.commit()
    return Response(status_code=204)
