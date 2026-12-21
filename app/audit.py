from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from .models import AuditLog, User

audit_logger = logging.getLogger("bjj.audit")


def client_ip(request: Request | None) -> str:
    if request is None:
        return ""
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return ""


def log_action(
    db: Session,
    action: str,
    *,
    request: Request | None = None,
    actor: User | None = None,
    target_id: str = "",
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> None:
    """ثبت رخداد حساس در جدول SQL (audit_logs) و خروجی JSON لاگ سرور.

    هیچ رمز عبور، توکن یا کد ملی نباید داخل details قرار بگیرد.
    """
    ip = client_ip(request)
    safe_details = details or {}
    row = AuditLog(
        actor_id=actor.id if actor else None,
        actor_name=(actor.full_name or actor.email or "") if actor else "",
        actor_role=actor.role if actor else "",
        action=action[:60],
        target_id=str(target_id)[:60],
        details=safe_details,
        ip=ip,
    )
    db.add(row)
    if commit:
        db.commit()

    audit_logger.info(
        json.dumps(
            {
                "event": "audit",
                "action": row.action,
                "actor_id": row.actor_id,
                "actor_role": row.actor_role,
                "target_id": row.target_id,
                "ip": ip,
                "details": safe_details,
            },
            ensure_ascii=False,
        )
    )
