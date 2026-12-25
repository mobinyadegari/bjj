from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    name_norm: Mapped[str] = mapped_column(String(200), default="", index=True)
    first_name: Mapped[str] = mapped_column(String(100), default="")
    last_name: Mapped[str] = mapped_column(String(100), default="")
    # ایمیل و کدملی نرمال‌شده؛ خالی = NULL تا قید یکتایی با «خالی» تداخل نکند
    email: Mapped[str | None] = mapped_column(String(254), unique=True, nullable=True)
    national_id: Mapped[str | None] = mapped_column(String(20), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    pw_version: Mapped[int] = mapped_column(Integer, default=1)
    group_name: Mapped[str] = mapped_column(String(100), default="بزرگسالان")
    belt_key: Mapped[str] = mapped_column(String(20), default="white")
    stripes: Mapped[int] = mapped_column(Integer, default=0)
    role: Mapped[str] = mapped_column(String(20), default="member")  # member|admin|superAdmin
    # کلیدهای دسترسی سفارشی ادمین؛ NULL = دسترسی‌های پیش‌فرض
    admin_permissions: Mapped[list | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    points: Mapped[int] = mapped_column(Integer, default=0)
    training_style: Mapped[str] = mapped_column(String(10), default="gi")
    branch_ids: Mapped[list] = mapped_column(JSON, default=list)
    gold_tick: Mapped[bool] = mapped_column(Boolean, default=False)
    assistant_tick: Mapped[bool] = mapped_column(Boolean, default=False)
    is_injured: Mapped[bool] = mapped_column(Boolean, default=False)
    hide_from_ranking: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    bio: Mapped[str] = mapped_column(Text, default="")
    gi_color: Mapped[str] = mapped_column(String(40), default="")
    nogi_color: Mapped[str] = mapped_column(String(40), default="")
    age: Mapped[int | None] = mapped_column(Integer, nullable=True)
    phone: Mapped[str] = mapped_column(String(40), default="")
    onboarding_done: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    awards: Mapped[list["Award"]] = relationship(
        cascade="all, delete-orphan", order_by="Award.seq.desc()", lazy="selectin"
    )
    point_logs: Mapped[list["PointLog"]] = relationship(
        cascade="all, delete-orphan", order_by="PointLog.seq.desc()", lazy="selectin"
    )
    competitions: Mapped[list["Competition"]] = relationship(
        cascade="all, delete-orphan", order_by="Competition.seq.desc()", lazy="selectin"
    )
    belt_history: Mapped[list["BeltHistory"]] = relationship(
        cascade="all, delete-orphan", order_by="BeltHistory.seq.desc()", lazy="selectin"
    )


class Award(Base):
    __tablename__ = "awards"

    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(40), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    date: Mapped[str] = mapped_column(String(60), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    type: Mapped[str] = mapped_column(String(20), default="gold")
    image_b64: Mapped[str] = mapped_column(Text, default="")


class PointLog(Base):
    __tablename__ = "point_logs"

    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    amount: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(500), default="")
    date: Mapped[str] = mapped_column(String(60), default="")


class UserImage(Base):
    __tablename__ = "user_images"

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), primary_key=True)  # photo|avatar|banner
    data: Mapped[bytes] = mapped_column(LargeBinary)
    mime: Mapped[str] = mapped_column(String(30), default="image/jpeg")
    version: Mapped[int] = mapped_column(Integer, default=1)


class Content(Base):
    """محتوای مشترک آکادمی (شعبه، سانس، تقویم، اطلاعیه، آموزش، لینک‌ها، ویدیو).

    ساختار data همان JSON‌ای است که اپ موبایل ذخیره می‌کند.
    """

    __tablename__ = "content"

    kind: Mapped[str] = mapped_column(String(20), primary_key=True)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class Attendance(Base):
    """رکورد حضور و غیاب روزانه؛ کلید ترکیبی (date, member_id) برای جلوگیری از ثبت تکراری."""

    __tablename__ = "attendance"

    date: Mapped[str] = mapped_column(String(10), primary_key=True)  # YYYY-MM-DD
    member_id: Mapped[str] = mapped_column(String(40), primary_key=True, index=True)
    time: Mapped[str] = mapped_column(String(40), default="")
    name: Mapped[str] = mapped_column(String(200), default="")
    style: Mapped[str] = mapped_column(String(10), default="gi")
    branch_id: Mapped[str] = mapped_column(String(40), default="")
    branch: Mapped[str] = mapped_column(String(200), default="")
    session_id: Mapped[str] = mapped_column(String(40), default="")
    session_label: Mapped[str] = mapped_column(String(100), default="")
    method: Mapped[str] = mapped_column(String(40), default="manual")
    recorded_by_id: Mapped[str] = mapped_column(String(32), default="")
    recorded_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditLog(Base):
    """گزارش رخدادهای حساس برای بررسی امنیتی و مدیریتی (فقط‌خواندنی برای ادمین پلاس)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    actor_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    actor_name: Mapped[str] = mapped_column(String(200), default="")
    actor_role: Mapped[str] = mapped_column(String(20), default="")
    action: Mapped[str] = mapped_column(String(60), index=True)
    target_id: Mapped[str] = mapped_column(String(60), default="", index=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class Competition(Base):
    __tablename__ = "competitions"

    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(40), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    comp_type: Mapped[str] = mapped_column(String(80), default="گی")
    date: Mapped[str] = mapped_column(String(60), default="")
    result: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")


class BeltHistory(Base):
    __tablename__ = "belt_history"

    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(40), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    belt_key: Mapped[str] = mapped_column(String(20), default="white")
    stripes: Mapped[int] = mapped_column(Integer, default=0)
    awarded_by: Mapped[str] = mapped_column(String(200), default="")
    date: Mapped[str] = mapped_column(String(60), default="")
    note: Mapped[str] = mapped_column(Text, default="")
