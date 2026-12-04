"""系统管理 / 监控 / 备份 / 通知 / 异步任务 / WebSocket（真实数据）。"""
from __future__ import annotations

import asyncio
import base64
import binascii
import shutil
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from jwt.exceptions import PyJWTError as JWTError
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal, get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import validation_error
from app.core.permissions import require_any_permission, require_permission
from app.core.responses import ok
from app.core.security import decode_token
from app.integrations import adapters
from app.models.ai import ModelCallLog
from app.models.audit import BackupRecord, Notification
from app.models.red import AgentPlan, AgentTask, Asset, EvidenceRecord, ToolExecution
from app.models.system import AsyncJob, JurisdictionProfile
from app.services import (
    audit_service,
    backup_service,
    event_bus,
    jurisdiction_service,
    metrics_service,
    model_gateway,
    notification_service,
    runtime_config,
    sandbox_service,
    secret_service,
    service_health_service,
    storage_service,
)

system_router = APIRouter(prefix="/system", tags=["系统管理"])
monitoring_router = APIRouter(prefix="/monitoring", tags=["监控中心"])
backup_router = APIRouter(prefix="/backups", tags=["备份中心"])
notification_router = APIRouter(prefix="/notifications", tags=["通知中心"])
job_router = APIRouter(prefix="/jobs", tags=["异步任务"])
ws_router = APIRouter(tags=["WebSocket"])


@system_router.get("/health")
async def health():
    db_ok = True
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_ok = False
    return ok({"liveness": "alive", "readiness": "ready" if db_ok else "degraded",
               "database": "ok" if db_ok else "unavailable"})


@system_router.get("/services")
async def services(principal: dict = Depends(get_current_principal)):
    """真实探测各外部集成；配置存在但不可用时返回 unhealthy，不伪造 healthy。"""
    return ok(await service_health_service.collect())


@system_router.get("/version")
async def version():
    return ok({"application_version": settings.app_version, "api_version": settings.api_version,
               "app_env": settings.app_env, "data_residence_region": settings.data_residence_region})


@system_router.get("/storage")
async def storage(principal: dict = Depends(require_permission("system.monitor.read"))):
    usage = storage_service.usage()
    disk = shutil.disk_usage(settings.storage_path)
    return ok({**usage, "disk_total": disk.total, "disk_used": disk.used,
               "disk_free": disk.free,
               "disk_used_ratio": round(disk.used / disk.total, 4) if disk.total else None,
               "s3_configured": bool(settings.s3_endpoint and settings.s3_bucket)})


@system_router.post("/storage/init-bucket")
async def init_bucket(principal: dict = Depends(require_permission("system.config.manage"))):
    result = storage_service.init_bucket()
    return ok(result, message="对象存储桶已初始化/检查；未配置 S3 时明确返回 local")


@system_router.post("/storage/objects")
async def put_object(payload: dict,
                     principal: dict = Depends(require_permission("system.config.manage"))):
    """上传入口采用 JSON base64，避免依赖 multipart；普通文档与隔离样本分目录。"""
    raw64 = str(payload.get("content_base64", ""))
    if "," in raw64 and raw64.strip().lower().startswith("data:"):
        raw64 = raw64.split(",", 1)[1]
    try:
        content = base64.b64decode(raw64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise validation_error("content_base64 不是合法 Base64") from exc
    result = storage_service.put_secure(
        str(payload.get("category", "knowledge")), str(payload.get("name", "artifact.bin")),
        content, max_bytes=int(payload.get("max_bytes") or settings.max_upload_bytes),
        quarantine=bool(payload.get("quarantine", False)),
    )
    return ok(result, message="对象已写入；隔离样本不会进入普通知识下载权限")


@system_router.post("/storage/presign")
async def presign(payload: dict,
                  principal: dict = Depends(require_permission("system.monitor.read"))):
    ref = str(payload.get("storage_ref", ""))
    if not ref:
        raise validation_error("缺少 storage_ref")
    url = storage_service.presign(ref, int(payload.get("expires_seconds", 600)))
    return ok({"storage_ref": ref, "url": url,
               "note": "本地存储不返回文件路径；请通过鉴权下载接口访问"})


@system_router.get("/storage/quarantine")
async def quarantine(principal: dict = Depends(require_permission("system.monitor.read"))):
    root = settings.storage_path / "quarantine"
    files = [{"name": p.name, "size": p.stat().st_size,
              "modified_at": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)}
             for p in root.rglob("*") if p.is_file()] if root.exists() else []
    return ok({"items": files, "total": len(files),
               "note": "隔离区文件默认不可下载；仅允许样本分析编排器按 run 授权读取"})


@system_router.get("/config")
async def get_config(principal: dict = Depends(require_any_permission(
        "system.monitor.read", "system.config.manage")),
                     db: AsyncSession = Depends(get_db)):
    values = await runtime_config.get_all(db, principal["organization_id"])
    return ok({"values": values, "defaults": runtime_config.DEFAULTS,
               "editable_keys": list(runtime_config.DEFAULTS.keys()),
               "boundary": "横向移动能力为平台硬边界，任何配置均无法开启"})


@system_router.put("/config")
async def update_config(payload: dict,
                        principal: dict = Depends(require_permission("system.config.manage")),
                        db: AsyncSession = Depends(get_db)):
    updated = {}
    for key, value in payload.items():
        await runtime_config.set_value(db, principal["organization_id"], key, value, principal["user_id"])
        updated[key] = value
    return ok({"updated": updated}, message="运行时配置已更新（立即生效）")


@system_router.get("/secrets")
async def list_secrets(principal: dict = Depends(require_any_permission(
        "ai.models.manage", "ai.knowledge.sync", "system.config.manage")),
        db: AsyncSession = Depends(get_db)):
    """只返回引用名、版本与密文指纹；明文永不回发。"""
    return ok({"vault": secret_service.vault_status(),
               "items": await secret_service.list_secrets(db, principal["organization_id"])})


@system_router.post("/secrets", status_code=201)
async def create_secret(payload: dict,
                        principal: dict = Depends(require_any_permission(
                            "ai.models.manage", "ai.knowledge.sync", "system.config.manage")),
                        db: AsyncSession = Depends(get_db)):
    ref = str(payload.get("ref", "")).strip()
    row = await secret_service.put_secret(
        db, principal["organization_id"], ref, str(payload.get("value", "")),
        name=str(payload.get("name", "")), actor_id=principal["user_id"],
    )
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "secret.created", "credential", row.id,
                               detail={"ref": ref, "key_version": row.key_version})
    await db.commit()
    return ok({"ref": row.ref, "key_version": row.key_version}, code="CREATED",
              message="凭据已加密写入保险箱；明文不会回发")


@system_router.delete("/secrets/{ref}")
async def delete_secret(ref: str,
                        principal: dict = Depends(require_any_permission(
                            "ai.models.manage", "ai.knowledge.sync", "system.config.manage")),
                        db: AsyncSession = Depends(get_db)):
    await secret_service.delete_secret(db, principal["organization_id"], ref)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "secret.deleted", "credential", ref, detail={"ref": ref})
    await db.commit()
    return ok({"ref": ref}, message="凭据引用已删除")


@system_router.get("/jurisdictions")
async def list_jurisdictions(principal: dict = Depends(get_current_principal),
                             db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    await jurisdiction_service.ensure_defaults(db, org)
    await db.commit()
    _, active_rules = await jurisdiction_service.get_active(db, org)
    rows = await jurisdiction_service.list_profiles(db, org)
    return ok({"active_code": active_rules.get("profile_code", "generic"),
               "active_rules": active_rules,
               "profiles": [{"code": p.code, "name": p.name, "rules": p.rules,
                             "enabled": p.enabled, "is_default": p.is_default,
                             "updated_at": p.updated_at} for p in rows],
               "boundary": "区域规则是可配置模板，不构成法律意见；上线前必须由当地合规负责人复核。"})


@system_router.put("/jurisdictions/active")
async def set_active_jurisdiction(payload: dict,
                                  principal: dict = Depends(require_permission("system.config.manage")),
                                  db: AsyncSession = Depends(get_db)):
    code = str(payload.get("code", "")).strip().lower()
    result = await jurisdiction_service.set_active(db, principal["organization_id"], code,
                                                   principal["user_id"])
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "jurisdiction.activated", "jurisdiction", code,
                               detail={"code": code})
    await db.commit()
    return ok(result, message="当前区域规则已切换；对模型外发与执行策略立即生效")


@system_router.put("/jurisdictions/{code}")
async def upsert_jurisdiction(code: str, payload: dict,
                              principal: dict = Depends(require_permission("system.config.manage")),
                              db: AsyncSession = Depends(get_db)):
    row = await jurisdiction_service.upsert_profile(
        db, principal["organization_id"], code,
        str(payload.get("name", code)), payload.get("rules") or {},
        bool(payload.get("enabled", True)),
    )
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "jurisdiction.updated", "jurisdiction", row.code,
                               detail={"code": row.code})
    await db.commit()
    return ok({"code": row.code, "name": row.name, "rules": row.rules,
               "enabled": row.enabled}, message="区域规则已更新")


@system_router.get("/execution-queue")
async def execution_queue(principal: dict = Depends(require_permission("system.monitor.read")),
                          db: AsyncSession = Depends(get_db)):
    from app.models.red import PlanExecutionQueue
    rows = (await db.execute(
        select(PlanExecutionQueue).where(PlanExecutionQueue.organization_id == principal["organization_id"])
        .order_by(PlanExecutionQueue.created_at.desc()).limit(100)
    )).scalars().all()
    return ok([{"plan_id": r.plan_id, "status": r.status, "lease_owner": r.lease_owner,
                "lease_expires_at": r.lease_expires_at, "heartbeat_at": r.heartbeat_at,
                "attempt_count": r.attempt_count, "last_error": r.last_error,
                "available_at": r.available_at, "updated_at": r.updated_at} for r in rows])


@monitoring_router.get("/overview")
async def overview(principal: dict = Depends(require_permission("system.monitor.read")),
                   db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)
    queued = await db.scalar(select(func.count()).select_from(AgentTask)
                             .where(AgentTask.organization_id == org, AgentTask.status == "queued"))
    running = await db.scalar(select(func.count()).select_from(AgentTask)
                              .where(AgentTask.organization_id == org, AgentTask.status == "running"))
    failed = await db.scalar(select(func.count()).select_from(AgentTask)
                             .where(AgentTask.organization_id == org,
                                    AgentTask.status == "failed", AgentTask.updated_at >= day_ago))
    tool_failed = await db.scalar(select(func.count()).select_from(ToolExecution)
                                  .where(ToolExecution.organization_id == org,
                                         ToolExecution.status == "failed",
                                         ToolExecution.created_at >= day_ago))
    model_failed = await db.scalar(select(func.count()).select_from(ModelCallLog)
                                   .where(ModelCallLog.organization_id == org,
                                          ModelCallLog.result == "failed",
                                          ModelCallLog.created_at >= day_ago))
    jobs_queued = await db.scalar(select(func.count()).select_from(AsyncJob)
                                  .where(AsyncJob.organization_id == org,
                                         AsyncJob.status.in_(["queued", "running"])))
    return ok({
        "metrics": {
            "api": metrics_service.snapshot(),
            "agent_tasks_queued": queued or 0,
            "agent_tasks_running": running or 0,
            "agent_tasks_failed_24h": failed or 0,
            "tool_failures_24h": tool_failed or 0,
            "model_failures_24h": model_failed or 0,
            "async_jobs_open": jobs_queued or 0,
            "model_circuit": model_gateway.status(),
        },
        "collected_at": now.isoformat(),
    })


@monitoring_router.get("/alerts")
async def alerts(principal: dict = Depends(require_permission("system.monitor.read")),
                 db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    items = []
    queued = await db.scalar(select(func.count()).select_from(AgentTask)
                             .where(AgentTask.organization_id == org, AgentTask.status == "queued")) or 0
    if queued > 50:
        items.append({"level": "warning", "code": "QUEUE_BACKLOG",
                      "message": f"任务队列积压 {queued} 条，超过阈值 50"})
    failed = await db.scalar(select(func.count()).select_from(AgentTask)
                             .where(AgentTask.organization_id == org, AgentTask.status == "failed")) or 0
    if failed:
        items.append({"level": "warning", "code": "TASK_FAILED",
                      "message": f"存在 {failed} 个失败任务，请查看复盘与执行证据"})
    services_status = [adapters.redis_status(), adapters.qdrant_status(), adapters.neo4j_status(),
                       adapters.model_gateway_status()]
    for item in services_status:
        name = getattr(item, "name", "")
        if name in ("qdrant", "neo4j") and not getattr(item, "healthy", False):
            detail = getattr(item, "detail", "")
            items.append({"level": "info", "code": "DEPENDENCY_DEGRADED",
                          "message": f"{name} 未就绪：{detail}"})
    disk = shutil.disk_usage(settings.storage_path)
    if disk.total and disk.used / disk.total > 0.85:
        items.append({"level": "critical", "code": "DISK_PRESSURE",
                      "message": "存储磁盘使用率超过 85%"})
    if model_gateway.status()["providers_circuit_open"]:
        items.append({"level": "warning", "code": "MODEL_CIRCUIT_OPEN",
                      "message": "存在模型供应商熔断"})
    return ok({"items": items})


@backup_router.get("")
async def list_backups(principal: dict = Depends(require_permission("system.backup.manage")),
                       db: AsyncSession = Depends(get_db)):
    rows = await backup_service.list_backups(db, principal["organization_id"])
    return ok([{"backup_id": r.id, "backup_type": r.backup_type, "status": r.status,
                "size_bytes": r.size_bytes, "checksum": r.checksum,
                "created_at": r.created_at, "completed_at": r.completed_at} for r in rows])


@backup_router.post("", status_code=201)
async def create_backup(principal: dict = Depends(require_permission("system.backup.manage")),
                        db: AsyncSession = Depends(get_db)):
    record = await backup_service.create_backup(db, principal)
    return ok({"backup_id": record.id, "status": record.status,
               "size_bytes": record.size_bytes, "checksum": record.checksum},
              code="CREATED", message="备份已完成")


@backup_router.post("/{backup_id}/verify")
async def verify_backup(backup_id: str,
                        principal: dict = Depends(require_permission("system.backup.manage")),
                        db: AsyncSession = Depends(get_db)):
    return ok(await backup_service.verify_backup(db, principal["organization_id"], backup_id))


@backup_router.post("/{backup_id}/restore")
async def restore_backup(backup_id: str, payload: dict,
                         principal: dict = Depends(require_permission("system.backup.manage")),
                         db: AsyncSession = Depends(get_db)):
    result = await backup_service.restore_backup(db, principal, backup_id, payload.get("confirm", ""))
    message = "恢复演练完成；生产主库未修改" if result.get("mode") == "restore_drill" else "恢复完成"
    return ok(result, message=message)


@notification_router.get("")
async def list_notifications(principal: dict = Depends(get_current_principal),
                             db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Notification).where(Notification.organization_id == principal["organization_id"])
        .order_by(Notification.created_at.desc()).limit(100)
    )
    return ok([{"id": n.id, "type": n.type, "title": n.title, "body": n.body, "read": n.read,
                "created_at": n.created_at} for n in result.scalars().all()])


@notification_router.get("/unread-count")
async def unread_count(principal: dict = Depends(get_current_principal),
                       db: AsyncSession = Depends(get_db)):
    count = await db.scalar(
        select(func.count()).select_from(Notification)
        .where(Notification.organization_id == principal["organization_id"],
               Notification.read == False)  # noqa: E712
    )
    return ok({"unread": count or 0})


@notification_router.post("/{notification_id}/read")
async def mark_read(notification_id: str, principal: dict = Depends(get_current_principal),
                    db: AsyncSession = Depends(get_db)):
    marked = await notification_service.mark_read(db, principal["organization_id"], notification_id)
    return ok({"marked": marked})


@notification_router.post("/read-all")
async def read_all(principal: dict = Depends(get_current_principal),
                   db: AsyncSession = Depends(get_db)):
    await db.execute(Notification.__table__.update()
                     .where(Notification.organization_id == principal["organization_id"])
                     .values(read=True))
    await db.commit()
    return ok({"marked_all_read": True})


@job_router.get("")
async def list_jobs(principal: dict = Depends(get_current_principal),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(AsyncJob).where(AsyncJob.organization_id == principal["organization_id"])
        .order_by(AsyncJob.created_at.desc()).limit(100)
    )).scalars().all()
    return ok([{"job_id": j.id, "job_type": j.job_type, "status": j.status,
                "progress": j.progress, "message": j.message,
                "created_at": j.created_at, "updated_at": j.updated_at} for j in rows])


@job_router.get("/{job_id}")
async def get_job(job_id: str, principal: dict = Depends(get_current_principal),
                  db: AsyncSession = Depends(get_db)):
    job = (await db.execute(
        select(AsyncJob).where(AsyncJob.id == job_id,
                               AsyncJob.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if job is None:
        return ok({"error": "任务不存在"}, code="RESOURCE_NOT_FOUND")
    return ok({"job_id": job.id, "job_type": job.job_type, "status": job.status,
               "progress": job.progress, "message": job.message, "result": job.result,
               "updated_at": job.updated_at})


async def _ws_authenticate(websocket: WebSocket) -> Optional[dict]:
    token = websocket.query_params.get("token")
    if not token:
        from app.core.security import parse_bearer
        token = parse_bearer(websocket.headers.get("authorization"))
    if not token:
        token = websocket.query_params.get("access_token")
    if not token:
        return None
    try:
        payload = decode_token(token)
    except JWTError:
        return None
    if payload.get("type") != "access":
        return None
    async with AsyncSessionLocal() as db:
        from app.models.core import User
        user = (await db.execute(select(User).where(User.id == payload.get("sub")))).scalar_one_or_none()
        if user is None or user.status != "active":
            return None
        return {"user_id": user.id, "organization_id": user.organization_id,
                "roles": payload.get("roles", []), "permissions": payload.get("permissions", [])}


@ws_router.websocket("/ws/agent/plan/{plan_id}")
@ws_router.websocket("/ws/plans/{plan_id}")
async def plan_ws(websocket: WebSocket, plan_id: str):
    principal = await _ws_authenticate(websocket)
    if principal is None:
        await websocket.close(code=4401)
        return
    from app.models.red import AgentPlan
    async with AsyncSessionLocal() as db:
        plan = (await db.execute(
            select(AgentPlan).where(AgentPlan.id == plan_id,
                                    AgentPlan.organization_id == principal["organization_id"])
        )).scalar_one_or_none()
    if plan is None:
        await websocket.close(code=4403)
        return
    await websocket.accept()
    queue = event_bus.bus.subscribe(plan_id)
    try:
        async with AsyncSessionLocal() as db:
            from app.services import agent_service
            snapshot = await agent_service.get_plan_queue(db, plan_id, principal["organization_id"])
        from fastapi.encoders import jsonable_encoder
        await websocket.send_json(jsonable_encoder({
            "event": "snapshot", "plan_id": plan_id,
            "data": snapshot, "ts": datetime.now(timezone.utc).isoformat(),
        }))
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=20)
                await websocket.send_json(jsonable_encoder(message))
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "heartbeat", "plan_id": plan_id,
                                           "ts": datetime.now(timezone.utc).isoformat()})
    except (WebSocketDisconnect, RuntimeError):
        pass
    except Exception:  # noqa: BLE001
        from app.core.logging import logger
        logger.exception("plan websocket failed plan_id=%s", plan_id)
    finally:
        event_bus.bus.unsubscribe(queue, plan_id)


@ws_router.websocket("/ws/events")
async def events_ws(websocket: WebSocket):
    principal = await _ws_authenticate(websocket)
    if principal is None:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = event_bus.bus.subscribe(None)
    try:
        await websocket.send_json({"event": "connected", "data": {"organization_id": principal["organization_id"]}})
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=20)
                await websocket.send_json(jsonable_encoder(message))
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "heartbeat"})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        event_bus.bus.unsubscribe(queue)
