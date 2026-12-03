"""系统管理 / 监控 / 备份 / 通知 / 异步任务 / WebSocket 脚手架路由。"""
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.integrations import adapters
from app.models.audit import Notification

system_router = APIRouter(prefix="/system", tags=["系统管理"])
monitoring_router = APIRouter(prefix="/monitoring", tags=["监控中心"])
backup_router = APIRouter(prefix="/backups", tags=["备份中心"])
notification_router = APIRouter(prefix="/notifications", tags=["通知中心"])
job_router = APIRouter(prefix="/jobs", tags=["异步任务"])
ws_router = APIRouter(tags=["WebSocket"])


@system_router.get("/health")
async def health():
    return ok({"liveness": "alive", "readiness": "ready"})


@system_router.get("/services")
async def services(principal: dict = Depends(get_current_principal)):
    statuses = [adapters.redis_status(), adapters.qdrant_status(), adapters.neo4j_status(),
                adapters.object_storage_status(), adapters.model_gateway_status(), adapters.github_status()]
    return ok([s.__dict__ for s in statuses])


@system_router.get("/version")
async def version():
    return ok({"application_version": settings.app_version, "api_version": settings.api_version,
               "app_env": settings.app_env, "data_residence_region": settings.data_residence_region})


@system_router.get("/storage")
async def storage(principal: dict = Depends(get_current_principal)):
    return ok({"storage_configured": bool(settings.s3_endpoint), "note": "容量指标待对象存储接入后上报"})


@monitoring_router.get("/overview")
async def overview(principal: dict = Depends(get_current_principal)):
    return ok({"metrics": {"api_errors": 0, "agent_jobs_pending": 0, "model_failures": 0},
               "note": "指标采集待监控适配器接入"})


@monitoring_router.get("/alerts")
async def alerts(principal: dict = Depends(get_current_principal)):
    return ok({"items": []})


@backup_router.get("")
async def list_backups(principal: dict = Depends(get_current_principal)):
    return ok({"items": [], "note": "备份记录与恢复审批流程待落地"})


@backup_router.post("", status_code=202)
async def create_backup(principal: dict = Depends(get_current_principal)):
    return ok({"status": "queued"}, code="ACCEPTED", message="备份任务已排队，待备份 Worker 执行")


@notification_router.get("")
async def list_notifications(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Notification).where(Notification.organization_id == principal["organization_id"])
        .order_by(Notification.created_at.desc()).limit(50)
    )
    return ok([{"id": n.id, "type": n.type, "title": n.title, "body": n.body, "read": n.read,
                "created_at": n.created_at} for n in result.scalars().all()])


@notification_router.get("/unread-count")
async def unread_count(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Notification).where(Notification.organization_id == principal["organization_id"], Notification.read == False)
    )
    return ok({"unread": len(result.scalars().all())})


@notification_router.post("/read-all")
async def read_all(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    from app.models.audit import Notification as N
    await db.execute(N.__table__.update().where(N.organization_id == principal["organization_id"]).values(read=True))
    await db.commit()
    return ok({"marked_all_read": True})


@job_router.get("/{job_id}")
async def get_job(job_id: str, principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    from app.models.system import AsyncJob
    result = await db.execute(
        select(AsyncJob).where(AsyncJob.id == job_id, AsyncJob.organization_id == principal["organization_id"])
    )
    job = result.scalar_one_or_none()
    if job is None:
        return ok({"error": "任务不存在"}, code="RESOURCE_NOT_FOUND")
    return ok({"job_id": job.id, "job_type": job.job_type, "status": job.status,
               "progress": job.progress, "message": job.message, "updated_at": job.updated_at})


@ws_router.websocket("/api/v1/ws/events")
async def events_ws(websocket: WebSocket):
    await websocket.accept()
    try:
        await websocket.send_json({"event": "connected", "data": {"note": "生产环境须使用短期连接凭据握手；任务权威状态以 HTTP/数据库为准"}})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        return
