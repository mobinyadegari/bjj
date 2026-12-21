import base64
import binascii
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from . import validators as v
from .audit import log_action
from .db import get_db
from .deps import STAFF, get_current_user, require_staff, require_super
from .models import Award, Content, PointLog, User, UserImage
from .routes_auth import new_user_id
from .security import digits_to_en, hash_password, norm
from .serializers import can_see_user, user_dict

router = APIRouter(prefix="/api/users", tags=["users"])


# ───────────── ساخت کاربر توسط ادمین ─────────────
class CreateUserBody(BaseModel):
    fullName: str = Field(max_length=200)
    firstName: str = Field(default="", max_length=100)
    lastName: str = Field(default="", max_length=100)
    group: str = Field(default="بزرگسالان", max_length=100)
    email: str = Field(default="", max_length=254)
    nationalId: str = Field(default="", max_length=20)
    password: str = Field(max_length=200)
    beltKey: str = "white"
    stripes: int = 0
    role: Literal["member", "admin", "superAdmin"] = "member"
    isActive: bool = True
    trainingStyle: Literal["gi", "nogi", "both"] = "gi"
    branchIds: list[str] = Field(default_factory=list, max_length=50)


def _branch_ids_exist(db: Session, ids: list[str]) -> list[str]:
    ids = list(dict.fromkeys(i for i in ids if i))
    if not ids:
        return []
    known = {
        c.id for c in db.scalars(select(Content).where(Content.kind == "branches", Content.id.in_(ids)))
    }
    return [i for i in ids if i in known]


@router.post("", status_code=201)
def create_user(body: CreateUserBody, request: Request, actor: User = Depends(require_staff), db: Session = Depends(get_db)):
    full = body.fullName.strip()
    err = (
        v.validate_name(full, "نام و نام خانوادگی")
        or v.validate_national_id(body.nationalId, required=False)
        or v.validate_email(body.email, required=False)
        or v.validate_password(body.password)
    )
    if err:
        raise HTTPException(422, err)
    if body.beltKey not in v.BELTS:
        raise HTTPException(422, "رنگ کمربند نامعتبر است.")

    email = norm(body.email) if body.email.strip() else None
    nid = digits_to_en(body.nationalId.strip()) or None
    if email and db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "این ایمیل قبلاً ثبت شده است.")
    if nid and db.scalar(select(User.id).where(User.national_id == nid)):
        raise HTTPException(409, "این کد ملی قبلاً ثبت شده است.")

    role = body.role if actor.role == "superAdmin" else "member"
    parts = full.split()
    first = body.firstName.strip() or (parts[0] if parts else "")
    last = body.lastName.strip() or (" ".join(parts[1:]) if len(parts) > 1 else "")
    user = User(
        id=new_user_id(),
        full_name=full,
        name_norm=norm(full),
        first_name=first,
        last_name=last,
        email=email,
        national_id=nid,
        password_hash=hash_password(body.password),
        group_name=body.group.strip() or "بزرگسالان",
        belt_key=body.beltKey,
        stripes=v.clamp_stripes(body.beltKey, body.stripes),
        role=role,
        is_active=body.isActive,
        training_style=body.trainingStyle,
        branch_ids=_branch_ids_exist(db, body.branchIds),
        gold_tick=role == "superAdmin",
    )
    db.add(user)
    try:
        db.flush()
        log_action(db, 'user.create', request=request, actor=actor, target_id=user.id, details={'role': user.role, 'beltKey': user.belt_key})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "ایمیل یا کد ملی تکراری است.")
    return user_dict(user, actor)


# ───────────── ویرایش ─────────────
class PatchUserBody(BaseModel):
    isActive: bool | None = None
    role: Literal["member", "admin", "superAdmin"] | None = None
    beltKey: str | None = None
    stripes: int | None = None
    goldTick: bool | None = None
    assistantTick: bool | None = None
    trainingStyle: Literal["gi", "nogi", "both"] | None = None
    branchIds: list[str] | None = Field(default=None, max_length=50)
    bio: str | None = Field(default=None, max_length=1000)
    giColor: str | None = Field(default=None, max_length=40)
    nogiColor: str | None = Field(default=None, max_length=40)
    isInjured: bool | None = None
    hideFromRanking: bool | None = None


def _get_user(db: Session, user_id: str) -> User:
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(404, "کاربر پیدا نشد.")
    return u


def _super_count(db: Session, exclude_id: str) -> int:
    return len(list(db.scalars(select(User.id).where(User.role == "superAdmin", User.id != exclude_id))))


@router.patch("/{user_id}")
def patch_user(
    user_id: str,
    body: PatchUserBody,
    request: Request,
    actor: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = _get_user(db, user_id)
    is_self = actor.id == target.id
    is_super = actor.role == "superAdmin"
    is_staff = actor.role in STAFF
    # ادمین معمولی فقط روی شاگردها اختیار دارد، نه روی ادمین‌ها
    staff_can_touch = is_super or (is_staff and target.role == "member")

    if body.isActive is not None:
        if not staff_can_touch:
            raise HTTPException(403, "دسترسی کافی ندارید.")
        target.is_active = body.isActive

    if body.role is not None and body.role != target.role:
        if not is_super:
            raise HTTPException(403, "فقط ادمین پلاس می‌تواند سطح دسترسی را تغییر دهد.")
        if target.role == "superAdmin" and _super_count(db, target.id) == 0:
            raise HTTPException(409, "حداقل یک ادمین پلاس باید باقی بماند؛ ابتدا ادمین پلاس دیگری تعیین کنید.")
        target.role = body.role

    if body.beltKey is not None or body.stripes is not None:
        if not is_super:
            raise HTTPException(403, "فقط ادمین پلاس می‌تواند کمربند را تغییر دهد.")
        belt = body.beltKey if body.beltKey is not None else target.belt_key
        if belt not in v.BELTS:
            raise HTTPException(422, "رنگ کمربند نامعتبر است.")
        stripes = body.stripes if body.stripes is not None else target.stripes
        target.belt_key = belt
        target.stripes = v.clamp_stripes(belt, stripes)

    if body.goldTick is not None or body.assistantTick is not None:
        if not is_super:
            raise HTTPException(403, "فقط ادمین پلاس می‌تواند تیک بدهد.")
        if body.goldTick is not None:
            target.gold_tick = body.goldTick
        if body.assistantTick is not None:
            target.assistant_tick = body.assistantTick

    if body.trainingStyle is not None or body.branchIds is not None:
        if not (is_self or staff_can_touch):
            raise HTTPException(403, "دسترسی کافی ندارید.")
        if body.trainingStyle is not None:
            target.training_style = body.trainingStyle
        if body.branchIds is not None:
            target.branch_ids = _branch_ids_exist(db, body.branchIds)

    if body.bio is not None or body.giColor is not None or body.nogiColor is not None:
        if not (is_self or staff_can_touch):
            raise HTTPException(403, "دسترسی کافی ندارید.")
        if body.bio is not None:
            target.bio = body.bio.strip()
        if body.giColor is not None:
            target.gi_color = body.giColor.strip()
        if body.nogiColor is not None:
            target.nogi_color = body.nogiColor.strip()

    if body.isInjured is not None:
        if not (is_self or staff_can_touch):
            raise HTTPException(403, "دسترسی کافی ندارید.")
        target.is_injured = body.isInjured

    if body.hideFromRanking is not None:
        if not (is_super or (is_self and is_staff)):
            raise HTTPException(403, "فقط اساتید و ادمین پلاس می‌توانند این گزینه را تغییر دهند.")
        target.hide_from_ranking = body.hideFromRanking

    changed = {k: v for k, v in body.model_dump(exclude_unset=True).items()}
    if changed:
        log_action(db, 'user.update', request=request, actor=actor, target_id=target.id, details=changed)
    db.commit()
    return user_dict(target, actor)


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: str, request: Request, actor: User = Depends(require_super), db: Session = Depends(get_db)):
    if user_id == actor.id:
        raise HTTPException(409, "حذف حساب خودتان مجاز نیست.")
    target = _get_user(db, user_id)
    if target.role == "superAdmin" and _super_count(db, target.id) == 0:
        raise HTTPException(409, "حداقل یک ادمین پلاس باید باقی بماند.")
    log_action(db, 'user.delete', request=request, actor=actor, target_id=target.id, details={'fullName': target.full_name, 'role': target.role})
    db.delete(target)
    db.commit()
    return Response(status_code=204)


class ResetPasswordBody(BaseModel):
    newPassword: str = Field(max_length=200)


@router.post("/{user_id}/password", status_code=204)
def reset_password(
    user_id: str,
    body: ResetPasswordBody,
    request: Request,
    actor: User = Depends(require_super),
    db: Session = Depends(get_db),
):
    err = v.validate_password(body.newPassword)
    if err:
        raise HTTPException(422, err)
    target = _get_user(db, user_id)
    target.password_hash = hash_password(body.newPassword)
    target.pw_version += 1
    log_action(db, 'user.password_reset', request=request, actor=actor, target_id=target.id)
    db.commit()
    return Response(status_code=204)


# ───────────── مدال و امتیاز ─────────────
class AwardBody(BaseModel):
    id: str | None = Field(default=None, max_length=40)
    title: str = Field(max_length=300)
    date: str = Field(default="", max_length=60)
    description: str = Field(default="", max_length=2000)
    type: Literal["gold", "silver", "bronze", "rank", "certificate"] = "gold"


@router.post("/{user_id}/awards", status_code=201)
def add_award(user_id: str, body: AwardBody, request: Request, actor: User = Depends(require_super), db: Session = Depends(get_db)):
    target = _get_user(db, user_id)
    if not body.title.strip():
        raise HTTPException(422, "عنوان مدال را وارد کنید.")
    award = Award(
        id=body.id or new_user_id(),
        user_id=target.id,
        title=body.title.strip(),
        date=body.date.strip(),
        description=body.description.strip(),
        type=body.type,
    )
    db.add(award)
    log_action(db, 'user.award_add', request=request, actor=actor, target_id=target.id, details={'awardId': award.id, 'title': award.title, 'type': award.type})
    db.commit()
    return {"id": award.id}


@router.put("/{user_id}/awards/{award_id}", status_code=204)
def update_award(
    user_id: str, award_id: str, body: AwardBody,
    actor: User = Depends(require_super), db: Session = Depends(get_db),
):
    award = db.scalar(select(Award).where(Award.user_id == user_id, Award.id == award_id))
    if award is None:
        raise HTTPException(404, "مدال پیدا نشد.")
    award.title = body.title.strip()
    award.date = body.date.strip()
    award.description = body.description.strip()
    award.type = body.type
    db.commit()
    return Response(status_code=204)


@router.delete("/{user_id}/awards/{award_id}", status_code=204)
def delete_award(user_id: str, award_id: str, request: Request, actor: User = Depends(require_super), db: Session = Depends(get_db)):
    award = db.scalar(select(Award).where(Award.user_id == user_id, Award.id == award_id))
    if award is not None:
        log_action(db, 'user.award_delete', request=request, actor=actor, target_id=user_id, details={'awardId': award_id})
        db.delete(award)
        db.commit()
    return Response(status_code=204)


class PointsBody(BaseModel):
    amount: int = Field(ge=-100000, le=100000)
    reason: str = Field(default="", max_length=500)
    date: str = Field(default="", max_length=60)


@router.post("/{user_id}/points", status_code=204)
def give_points(user_id: str, body: PointsBody, request: Request, actor: User = Depends(require_super), db: Session = Depends(get_db)):
    target = _get_user(db, user_id)
    target.points += body.amount
    db.add(PointLog(user_id=target.id, amount=body.amount, reason=body.reason.strip(), date=body.date.strip()))
    log_action(db, 'user.points', request=request, actor=actor, target_id=target.id, details={'amount': body.amount, 'reason': body.reason.strip()})
    db.commit()
    return Response(status_code=204)


# ───────────── تصاویر (کارت/آواتار/بنر) ─────────────
Kind = Literal["photo", "avatar", "banner"]


class ImageBody(BaseModel):
    data: str  # base64


def _sniff_mime(raw: bytes) -> str | None:
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def can_edit_image(actor: User, target: User, kind: str) -> bool:
    if kind == "photo":  # عکس کارت: خود فرد یا ادمین/ادمین پلاس
        return actor.id == target.id or actor.role in STAFF
    return actor.id == target.id or actor.role == "superAdmin"  # آواتار/بنر


def can_view_image(viewer: User, target: User, kind: str) -> bool:
    if kind == "photo":
        return viewer.id == target.id or viewer.role in STAFF
    return can_see_user(viewer, target)


@router.put("/{user_id}/images/{kind}", status_code=204)
def put_image(
    user_id: str, kind: Kind, body: ImageBody,
    actor: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    target = _get_user(db, user_id)
    if not can_edit_image(actor, target, kind):
        raise HTTPException(403, "دسترسی کافی ندارید.")
    try:
        raw = base64.b64decode(body.data, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "تصویر نامعتبر است.")
    if not raw or len(raw) > config.MAX_IMAGE_BYTES:
        raise HTTPException(413, "حجم تصویر زیاد است.")
    mime = _sniff_mime(raw)
    if mime is None:
        raise HTTPException(422, "فقط تصویر JPEG، PNG یا WebP مجاز است.")
    img = db.get(UserImage, (target.id, kind))
    if img is None:
        db.add(UserImage(user_id=target.id, kind=kind, data=raw, mime=mime, version=1))
    else:
        img.data, img.mime, img.version = raw, mime, img.version + 1
    db.commit()
    return Response(status_code=204)


@router.delete("/{user_id}/images/{kind}", status_code=204)
def delete_image(
    user_id: str, kind: Kind,
    actor: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    target = _get_user(db, user_id)
    if not can_edit_image(actor, target, kind):
        raise HTTPException(403, "دسترسی کافی ندارید.")
    img = db.get(UserImage, (target.id, kind))
    if img is not None:
        db.delete(img)
        db.commit()
    return Response(status_code=204)


@router.get("/{user_id}/images/{kind}")
def get_image(
    user_id: str, kind: Kind,
    viewer: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    target = _get_user(db, user_id)
    if not can_view_image(viewer, target, kind):
        raise HTTPException(403, "دسترسی کافی ندارید.")
    img = db.get(UserImage, (target.id, kind))
    if img is None:
        raise HTTPException(404, "تصویری ثبت نشده است.")
    return Response(
        content=img.data,
        media_type=img.mime,
        headers={"ETag": str(img.version), "Cache-Control": "private, max-age=0"},
    )
