"""平台可观测中心与四级告警。

汇总已有真实数据源，不伪造健康状态：
- API/数据库、规划队列、工具执行、模型调用；
- 知识源同步、连接器健康、对象存储、Redis/Qdrant；
- 告警按 critical/high/medium/low 分级，重复键合并，支持确认/解决与恢复记录。
"""
from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.audit import SecurityEvent
from app.models.extended import ExternalConnector, KnowledgeSource, PlatformAlert
from app.models.red import AgentTask, PlanExecutionQueue, ToolExecution
from app.models.ai import ModelCallLog
from app.services import connector_service, knowledge_connector_service, metrics_service, storage_service
from app.integrations import adapters


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _upsert_alert(db: AsyncSession, organization_id: str, severity: str, source: str,
                        key: str, title: str, detail: dict) -> PlatformAlert:
    row = (await db.execute(
        select(PlatformAlert).where(PlatformAlert.organization_id == organization_id,
                                    PlatformAlert.alert_key == key,
                                    PlatformAlert.status.in_(["open", "acknowledged"]))
    )).scalar_one_or_none()
    now = _now()
    if row is None:
        row = PlatformAlert(organization_id=organization_id, severity=severity, source=source,
                            alert_key=key, title=title[:300], detail=detail, status="open",
                            first_seen_at=now, last_seen_at=now)
        db.add(row)
    else:
        row.severity = severity
        row.title = title[:300]
        row.detail = detail
        row.last_seen_at = now
    return row


async def collect(db: AsyncSession, organization_id: str) -> dict:
    now = _now()
    day_ago = now - timedelta(hours=24)
    db_ok = True
    db_latency_ms = 0
    try:
        import time
        started = time.perf_counter()
        await db.execute(text("SELECT 1"))
        db_latency_ms = int((time.perf_counter() - started) * 1000)
    except Exception:  # noqa: BLE001
        db_ok = False

    queued_plans = await db.scalar(select(func.count()).select_from(PlanExecutionQueue)
                                   .where(PlanExecutionQueue.organization_id == organization_id,
                                          PlanExecutionQueue.status == "queued"))
    running_plans = await db.scalar(select(func.count()).select_from(PlanExecutionQueue)
                                    .where(PlanExecutionQueue.organization_id == organization_id,
                                           PlanExecutionQueue.status == "running"))
    stale_plans = await db.scalar(select(func.count()).select_from(PlanExecutionQueue)
                                  .where(PlanExecutionQueue.organization_id == organization_id,
                                         PlanExecutionQueue.status == "running",
                                         PlanExecutionQueue.lease_expires_at < now))
    queued_tasks = await db.scalar(select(func.count()).select_from(AgentTask)
                                   .where(AgentTask.organization_id == organization_id,
                                          AgentTask.status == "queued"))
    tool_failed = await db.scalar(select(func.count()).select_from(ToolExecution)
                                  .where(ToolExecution.organization_id == organization_id,
                                         ToolExecution.created_at >= day_ago,
                                         ToolExecution.status == "failed"))
    model_failed = await db.scalar(select(func.count()).select_from(ModelCallLog)
                                   .where(ModelCallLog.organization_id == organization_id,
                                          ModelCallLog.created_at >= day_ago,
                                          ModelCallLog.result == "failed"))
    knowledge = await knowledge_connector_service.health(db, organization_id)
    source_degraded = (await db.execute(
        select(KnowledgeSource).where(KnowledgeSource.organization_id == organization_id,
                                      KnowledgeSource.status == "degraded")
    )).scalars().all()
    connectors = (await db.execute(
        select(ExternalConnector).where(ExternalConnector.organization_id == organization_id)
    )).scalars().all()
    connector_down = [c for c in connectors if c.enabled and c.status in ("offline", "unavailable", "credential_missing")]
    disk = shutil.disk_usage(settings.storage_path)
    storage_ratio = round(disk.used / disk.total, 4) if disk.total else 0.0
    services = []
    for name, status_fn in (("redis", adapters.redis_status), ("qdrant", adapters.qdrant_status),
                            ("object_storage", adapters.object_storage_status)):
        try:
            item = status_fn()
            services.append({"name": name, **getattr(item, "__dict__", {})})
        except Exception as exc:  # noqa: BLE001
            services.append({"name": name, "configured": False, "detail": exc.__class__.__name__})

    snapshot = {
        "generated_at": now, "database": {"ok": db_ok, "latency_ms": db_latency_ms},
        "queue": {"queued_plans": queued_plans, "running_plans": running_plans,
                  "stale_leases": stale_plans, "queued_tasks": queued_tasks},
        "tools": {"failed_24h": tool_failed}, "models": {"failed_24h": model_failed},
        "knowledge": knowledge, "connectors": {"total": len(connectors),
                                              "enabled": sum(1 for c in connectors if c.enabled),
                                              "down": len(connector_down)},
        "storage": {**storage_service.usage(), "disk_used_ratio": storage_ratio,
                    "disk_free": disk.free},
        "services": services,
        "metrics": metrics_service.snapshot(),
    }
    # 告警规则
    if not db_ok:
        await _upsert_alert(db, organization_id, "critical", "database", "db.unavailable",
                            "数据库不可用", snapshot["database"])
    if stale_plans:
        await _upsert_alert(db, organization_id, "high", "queue", "queue.stale_leases",
                            "存在租约过期的规划任务", {"count": stale_plans})
    if source_degraded:
        await _upsert_alert(db, organization_id, "high", "knowledge", "knowledge.source.degraded",
                            "核心知识源同步降级", {"sources": [s.source_key for s in source_degraded]})
    if connector_down:
        await _upsert_alert(db, organization_id, "high", "connector", "connector.down",
                            "外部连接器不可用", {"connectors": [c.connector_key for c in connector_down]})
    if storage_ratio >= 0.85:
        await _upsert_alert(db, organization_id, "medium", "storage", "storage.disk.high",
                            "存储磁盘使用率超过 85%", {"ratio": storage_ratio})
    if tool_failed >= 5:
        await _upsert_alert(db, organization_id, "medium", "tool", "tool.failures",
                            "24 小时工具失败次数偏高", {"failed": tool_failed})
    if model_failed >= 5:
        await _upsert_alert(db, organization_id, "medium", "model", "model.failures",
                            "24 小时模型失败次数偏高", {"failed": model_failed})
    await db.flush()
    return snapshot


async def list_alerts(db: AsyncSession, organization_id: str, status: str = "open",
                      limit: int = 100) -> List[PlatformAlert]:
    stmt = select(PlatformAlert).where(PlatformAlert.organization_id == organization_id)
    if status and status != "all":
        stmt = stmt.where(PlatformAlert.status == status)
    return (await db.execute(stmt.order_by(PlatformAlert.last_seen_at.desc())
                             .limit(min(limit, 300)))).scalars().all()


async def acknowledge(db: AsyncSession, organization_id: str, alert_id: str,
                      actor_id: str, note: str = "") -> PlatformAlert:
    row = (await db.execute(
        select(PlatformAlert).where(PlatformAlert.id == alert_id,
                                    PlatformAlert.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise ValueError("告警不存在")
    row.status = "acknowledged"
    row.acknowledged_by = actor_id
    row.acknowledged_at = _now()
    row.resolution_note = note[:1000]
    await db.flush()
    return row


async def resolve(db: AsyncSession, organization_id: str, alert_id: str,
                  actor_id: str, note: str = "") -> PlatformAlert:
    row = (await db.execute(
        select(PlatformAlert).where(PlatformAlert.id == alert_id,
                                    PlatformAlert.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise ValueError("告警不存在")
    row.status = "resolved"
    row.resolved_at = _now()
    row.resolution_note = note[:1000]
    db.add(SecurityEvent(organization_id=organization_id, event_type="platform.alert.resolved",
                         severity=row.severity, actor_id=actor_id,
                         description=f"{row.title}: {note}"[:2000], status="closed",
                         created_at=_now()))
    await db.flush()
    return row
