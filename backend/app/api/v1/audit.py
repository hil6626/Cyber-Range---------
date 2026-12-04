"""审计中心 API（只读；审计记录不可由业务身份修改/删除）。"""
import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.audit import AuditLog
from app.services import runtime_config

router = APIRouter(prefix="/audit", tags=["审计中心"])


def _filtered_stmt(principal: dict, event_type: Optional[str], result: Optional[str]):
    stmt = select(AuditLog).where(AuditLog.organization_id == principal["organization_id"])
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
    if result:
        stmt = stmt.where(AuditLog.result == result)
    return stmt


@router.get("/events")
async def list_events(principal: dict = Depends(require_permission("system.audit.read")),
                      db: AsyncSession = Depends(get_db), limit: int = 50,
                      event_type: Optional[str] = Query(default=None),
                      result: Optional[str] = Query(default=None)):
    limit = min(limit, 500)
    rows = (await db.execute(
        _filtered_stmt(principal, event_type, result)
        .order_by(AuditLog.created_at.desc()).limit(limit)
    )).scalars().all()
    return ok([{
        "id": e.id, "event_type": e.event_type, "actor_id": e.actor_id,
        "resource_type": e.resource_type, "resource_id": e.resource_id,
        "request_id": e.request_id, "result": e.result, "ip_address": e.ip_address,
        "created_at": e.created_at,
    } for e in rows])


@router.get("/export")
async def export_events(principal: dict = Depends(require_permission("system.audit.read")),
                        db: AsyncSession = Depends(get_db),
                        event_type: Optional[str] = Query(default=None),
                        result: Optional[str] = Query(default=None),
                        limit: int = Query(default=20000, ge=1, le=50000)):
    """导出审计日志 CSV：仅本地下载，不向任何外部地址推送。"""
    rows = (await db.execute(
        _filtered_stmt(principal, event_type, result)
        .order_by(AuditLog.created_at.desc()).limit(limit)
    )).scalars().all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["时间", "事件类型", "操作者", "资源类型", "资源ID",
                     "请求ID", "结果", "IP", "详情"])
    for e in rows:
        writer.writerow([e.created_at.isoformat() if e.created_at else "", e.event_type,
                         e.actor_id or "", e.resource_type or "", e.resource_id or "",
                         e.request_id or "", e.result or "", e.ip_address or "",
                         str(e.detail or "").replace("\n", " ")])
    filename = f"audit-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}.csv"
    return StreamingResponse(
        iter([buffer.getvalue()]), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/retention")
async def get_retention(principal: dict = Depends(require_permission("system.audit.read")),
                        db: AsyncSession = Depends(get_db)):
    days = await runtime_config.get(db, principal["organization_id"], "audit_retention_days", 0)
    earliest = (await db.execute(
        select(AuditLog.created_at).where(AuditLog.organization_id == principal["organization_id"])
        .order_by(AuditLog.created_at.asc()).limit(1)
    )).scalar_one_or_none()
    total = len((await db.execute(
        _filtered_stmt(principal, None, None).limit(100000)
    )).scalars().all())
    return ok({"retention_days": int(days or 0), "total_events": total,
               "earliest_event_at": earliest,
               "options": [7, 30, 90, 0],
               "note": "0 表示不自动清理；自动清理默认关闭，仅本地执行"})


@router.put("/retention")
async def set_retention(payload: dict,
                        principal: dict = Depends(require_permission("system.config.manage")),
                        db: AsyncSession = Depends(get_db)):
    days = int(payload.get("retention_days", 0))
    if days not in (0, 7, 30, 90):
        raise validation_error("保留周期只支持 7 / 30 / 90 / 0（不清理）")
    await runtime_config.set_value(db, principal["organization_id"], "audit_retention_days",
                                   days, principal["user_id"])
    return ok({"retention_days": days}, message="审计保留策略已更新")


@router.post("/retention/purge")
async def purge_expired(payload: dict | None = None,
                        principal: dict = Depends(require_permission("system.config.manage")),
                        db: AsyncSession = Depends(get_db)):
    """按保留期清理过期审计日志。

    默认 dry_run=true 只统计不删除；真实删除必须显式传 dry_run=false 且已配置保留天数>0。
    """
    body = payload or {}
    dry_run = bool(body.get("dry_run", True))
    days = int(await runtime_config.get(db, principal["organization_id"], "audit_retention_days", 0))
    if days <= 0:
        return ok({"purged": 0, "dry_run": dry_run,
                   "note": "未配置保留天数，未执行任何删除"})
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    expired = (await db.execute(
        select(AuditLog).where(AuditLog.organization_id == principal["organization_id"],
                               AuditLog.created_at < cutoff)
    )).scalars().all()
    if dry_run:
        return ok({"purged": 0, "candidate": len(expired), "cutoff": cutoff, "dry_run": True})
    for e in expired:
        await db.delete(e)
    await db.commit()
    return ok({"purged": len(expired), "cutoff": cutoff, "dry_run": False},
              message=f"已清理 {len(expired)} 条过期审计日志")

