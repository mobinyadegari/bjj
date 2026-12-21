import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import validators as v
from .audit import log_action
from .db import get_db
from .deps import require_staff, require_super
from .models import Attendance, User

router = APIRouter(prefix="/api/attendance", tags=["attendance"])

_DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class AttendanceBody(BaseModel):
    date: str = Field(max_length=10)
    time: str = Field(default="", max_length=40)
    memberId: str = Field(max_length=40)
    name: str = Field(default="", max_length=200)
    style: str = Field(default="gi", max_length=10)
    branchId: str = Field(default="", max_length=40)
    branch: str = Field(default="", max_length=200)
    sessionId: str = Field(default="", max_length=40)
    sessionLabel: str = Field(default="", max_length=100)
    method: str = Field(default="manual", max_length=40)
    by: str = Field(default="", max_length=200)


def _to_dict(r: Attendance) -> dict:
    return {
        "date": r.date,
        "time": r.time,
        "memberId": r.member_id,
        "name": r.name,
        "style": r.style,
        "branchId": r.branch_id,
        "branch": r.branch,
        "sessionId": r.session_id,
        "sessionLabel": r.session_label,
        "method": r.method,
        "by": r.recorded_by,
        "recordedById": r.recorded_by_id,
        "sent": True,
    }


@router.get("")
def list_attendance(
    date: str | None = Query(default=None, max_length=10),
    memberId: str | None = Query(default=None, max_length=40),
    actor: User = Depends(require_staff),
    db: Session = Depends(get_db),
):
    stmt = select(Attendance).order_by(Attendance.date.desc(), Attendance.created_at.desc())
    if date:
        if not _DATE_RX.match(date):
            raise HTTPException(422, "فرمت تاریخ نامعتبر است (YYYY-MM-DD).")
        stmt = stmt.where(Attendance.date == date)
    if memberId:
        stmt = stmt.where(Attendance.member_id == memberId)
    rows = list(db.scalars(stmt.limit(1000)))
    return [_to_dict(r) for r in rows]


@router.post("", status_code=201)
def record_attendance(
    body: AttendanceBody,
    request: Request,
    actor: User = Depends(require_super),
    db: Session = Depends(get_db),
):
    date = body.date.strip()
    member_id = body.memberId.strip()
    if not _DATE_RX.match(date):
        raise HTTPException(422, "فرمت تاریخ نامعتبر است (YYYY-MM-DD).")
    if not member_id:
        raise HTTPException(422, "شناسه ورزشکار الزامی است.")
    style = body.style.strip() if body.style else "gi"
    if style not in v.STYLES:
        raise HTTPException(422, "نوع تمرین نامعتبر است.")

    target = db.get(User, member_id)
    if target is None:
        raise HTTPException(404, "ورزشکار پیدا نشد.")
    display_name = body.name.strip() or target.full_name

    row = db.get(Attendance, (date, member_id))
    if row is None:
        row = Attendance(
            date=date,
            member_id=member_id,
            time=body.time.strip(),
            name=display_name,
            style=style,
            branch_id=body.branchId.strip(),
            branch=body.branch.strip(),
            session_id=body.sessionId.strip(),
            session_label=body.sessionLabel.strip(),
            method=body.method.strip() or "manual",
            recorded_by_id=actor.id,
            recorded_by=actor.full_name or body.by.strip(),
        )
        db.add(row)
    else:
        row.time = body.time.strip() or row.time
        row.name = display_name or row.name
        row.style = style
        row.branch_id = body.branchId.strip()
        row.branch = body.branch.strip()
        row.session_id = body.sessionId.strip()
        row.session_label = body.sessionLabel.strip()
        row.method = body.method.strip() or row.method
        row.recorded_by_id = actor.id
        row.recorded_by = actor.full_name or body.by.strip()

    log_action(
        db,
        "attendance.mark",
        request=request,
        actor=actor,
        target_id=member_id,
        details={"date": date, "style": style, "method": row.method},
    )
    db.commit()
    return _to_dict(row)


@router.delete("/{date}/{member_id}", status_code=204)
def delete_attendance(
    date: str,
    member_id: str,
    request: Request,
    actor: User = Depends(require_super),
    db: Session = Depends(get_db),
):
    if not _DATE_RX.match(date):
        raise HTTPException(422, "فرمت تاریخ نامعتبر است (YYYY-MM-DD).")
    row = db.get(Attendance, (date, member_id))
    if row is not None:
        db.delete(row)
        log_action(
            db,
            "attendance.unmark",
            request=request,
            actor=actor,
            target_id=member_id,
            details={"date": date},
        )
        db.commit()
    return Response(status_code=204)
