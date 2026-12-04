"""可观测性 API：平台快照、告警确认/解决、Prometheus 指标已由 /metrics 暴露。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import not_found
from app.core.permissions import require_permission
from app.core.responses import ok
from app.services import audit_service, observability_service

router = APIRouter(prefix="/monitoring", tags=["可观测中心"])


class AlertAction(BaseModel):
    note: str = ""


@router.get("/platform")
async def platform(principal: dict = Depends(require_permission("system.monitor.read")),
                   db: AsyncSession = Depends(get_db)):
    snapshot = await observability_service.collect(db, principal["organization_id"])
    # collect 会 upsert 告警；必须提交，否则告警只在当前请求事务内可见。
    await db.commit()
    return ok(snapshot)


@router.get("/alerts")
async def platform_alerts(status: str = Query(default="open", pattern="^(open|acknowledged|resolved|all)$"),
                 limit: int = Query(default=100, ge=1, le=300),
                 principal: dict = Depends(require_permission("system.monitor.read")),
                 db: AsyncSession = Depends(get_db)):
    rows = await observability_service.list_alerts(db, principal["organization_id"], status, limit)
    return ok([{"alert_id": r.id, "severity": r.severity, "source": r.source,
                "alert_key": r.alert_key, "title": r.title, "detail": r.detail,
                "status": r.status, "first_seen_at": r.first_seen_at,
                "last_seen_at": r.last_seen_at, "acknowledged_by": r.acknowledged_by,
                "acknowledged_at": r.acknowledged_at, "resolved_at": r.resolved_at,
                "resolution_note": r.resolution_note} for r in rows])


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge(alert_id: str, payload: AlertAction,
                      principal: dict = Depends(require_permission("system.monitor.read")),
                      db: AsyncSession = Depends(get_db)):
    try:
        row = await observability_service.acknowledge(
            db, principal["organization_id"], alert_id, principal["user_id"], payload.note)
    except ValueError as exc:
        raise not_found("告警") from exc
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "alert.acknowledged", "platform_alert", row.id,
                               detail={"severity": row.severity, "key": row.alert_key})
    await db.commit()
    return ok({"alert_id": row.id, "status": row.status}, message="告警已确认")


@router.post("/alerts/{alert_id}/resolve")
async def resolve(alert_id: str, payload: AlertAction,
                  principal: dict = Depends(require_permission("system.monitor.read")),
                  db: AsyncSession = Depends(get_db)):
    try:
        row = await observability_service.resolve(
            db, principal["organization_id"], alert_id, principal["user_id"], payload.note)
    except ValueError as exc:
        raise not_found("告警") from exc
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "alert.resolved", "platform_alert", row.id,
                               detail={"severity": row.severity, "key": row.alert_key})
    await db.commit()
    return ok({"alert_id": row.id, "status": row.status}, message="告警已解决并写入安全事件")
