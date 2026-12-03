"""审计中心 API（只读；审计记录不可由业务身份修改/删除）。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.models.audit import AuditLog

router = APIRouter(prefix="/audit", tags=["审计中心"])


@router.get("/events")
async def list_events(principal: dict = Depends(get_current_principal),
                      db: AsyncSession = Depends(get_db), limit: int = 50):
    limit = min(limit, 100)
    result = await db.execute(
        select(AuditLog).where(AuditLog.organization_id == principal["organization_id"])
        .order_by(AuditLog.created_at.desc()).limit(limit)
    )
    return ok([{
        "id": e.id, "event_type": e.event_type, "actor_id": e.actor_id,
        "resource_type": e.resource_type, "resource_id": e.resource_id,
        "request_id": e.request_id, "result": e.result, "created_at": e.created_at,
    } for e in result.scalars().all()])
