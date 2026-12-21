from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .deps import require_super
from .models import AuditLog, User

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get("")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    action: str | None = Query(default=None, max_length=60),
    target_id: str | None = Query(default=None, max_length=60),
    _: User = Depends(require_super),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action.strip())
    if target_id:
        stmt = stmt.where(AuditLog.target_id == target_id.strip())
    rows = list(db.scalars(stmt.limit(limit)))
    return [
        {
            "id": r.id,
            "actorId": r.actor_id,
            "actorName": r.actor_name,
            "actorRole": r.actor_role,
            "action": r.action,
            "targetId": r.target_id,
            "details": r.details,
            "ip": r.ip,
            "createdAt": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
