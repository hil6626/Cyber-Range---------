"""审计服务：追加写入业务事件；普通业务身份不可修改/删除审计记录。"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog


async def record(
    db: AsyncSession,
    organization_id: Optional[str],
    actor_id: Optional[str],
    event_type: str,
    resource_type: str = "",
    resource_id: Optional[str] = None,
    request_id: str = "",
    result: str = "success",
    detail: Optional[dict] = None,
) -> AuditLog:
    event = AuditLog(
        organization_id=organization_id,
        actor_id=actor_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        request_id=request_id,
        result=result,
        detail=detail or {},
        created_at=datetime.now(timezone.utc),
    )
    db.add(event)
    return event
