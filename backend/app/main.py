"""FastAPI 应用入口。"""
import asyncio
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app.api.router import api_router
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import AppError
from app.core.logging import logger
from app.models.core import Organization
from app.services import (
    agent_runtime,
    connector_service,
    knowledge_connector_service,
    knowledge_sync_service,
    metrics_service,
    ollama_service,
    observability_service,
    redis_service,
    seed_service,
    storage_service,
    supply_chain_service,
)


async def _knowledge_auto_sync_loop() -> None:
    """每 60 秒巡检一次到期仓库与外部情报源；Redis 可用时只允许一个实例执行。"""
    from sqlalchemy import select

    while True:
        try:
            # 领导锁必须覆盖整个同步过程；只判断不持有会让多个实例同时外呼。
            async with redis_service.leader_lock("knowledge-auto-sync", 300) as leader:
                if not leader:
                    await asyncio.sleep(60)
                    continue
                triggered = await knowledge_sync_service.auto_sync_tick()
                if triggered:
                    logger.info("知识源自动同步触发 %d 个仓库", len(triggered))
                async with AsyncSessionLocal() as db:
                    orgs = (await db.execute(select(Organization.id))).scalars().all()
                    for org_id in orgs:
                        await knowledge_connector_service.ensure_defaults(db, org_id)
                        due = await knowledge_connector_service.due_sources(db, org_id)
                        for source in due:
                            try:
                                result = await knowledge_connector_service.sync_source(db, org_id, source.id)
                                await db.commit()
                                logger.info("情报源自动同步 %s fetched=%s", source.source_key,
                                            result.get("fetched"))
                            except Exception as exc:  # noqa: BLE001
                                await db.rollback()
                                logger.warning("情报源自动同步失败 %s: %s", source.source_key, exc)
                        await db.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("知识源自动同步巡检失败: %s", exc)
        await asyncio.sleep(60)


async def _observability_loop() -> None:
    """周期采集平台快照并落库告警；Redis 领导锁避免多实例重复写。"""
    from sqlalchemy import select

    while True:
        try:
            async with redis_service.leader_lock("platform-observability", 180) as leader:
                if not leader:
                    await asyncio.sleep(120)
                    continue
                async with AsyncSessionLocal() as db:
                    orgs = (await db.execute(select(Organization.id))).scalars().all()
                    for org_id in orgs:
                        try:
                            await observability_service.collect(db, org_id)
                            await db.commit()
                        except Exception as exc:  # noqa: BLE001
                            await db.rollback()
                            logger.warning("平台可观测采集失败 org=%s: %s", org_id, exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("平台可观测巡检失败: %s", exc)
        await asyncio.sleep(120)


async def _ensure_extension_defaults() -> None:
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        org_id = (await db.execute(select(Organization.id).limit(1))).scalar_one_or_none()
        if not org_id:
            return
        await knowledge_connector_service.ensure_defaults(db, org_id)
        await connector_service.ensure_builtin_connectors(db, org_id)
        await supply_chain_service.ensure_defaults(db, org_id)
        await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    storage_service.init_storage()
    if settings.is_production:
        try:
            bucket = storage_service.init_bucket()
            logger.info("对象存储初始化 backend=%s bucket=%s", bucket.get("backend"),
                        bucket.get("bucket"))
        except Exception as exc:  # noqa: BLE001
            logger.warning("对象存储桶初始化失败（将在监控中心告警）: %s", exc)
        if settings.jwt_secret_key == "dev-only-change-me-in-production" or len(settings.jwt_secret_key) < 32:
            raise RuntimeError("生产环境必须注入长度≥32的 JWT_SECRET_KEY，禁止使用开发默认值")
        if not settings.credential_encryption_key or len(settings.credential_encryption_key) < 32:
            raise RuntimeError("生产环境必须注入长度≥32的 CREDENTIAL_ENCRYPTION_KEY，凭据保险箱拒绝弱密钥启动")
    # 生产环境结构变更只允许 Alembic；本地/测试才允许 create_all + 演示种子
    if settings.app_env != "production":
        await seed_service.create_schema_local()
        await seed_service.seed_if_empty()
        await seed_service.ensure_capability_tools()
        await seed_service.ensure_ollama_provider()
    else:
        bootstrap = await seed_service.bootstrap_production()
        if bootstrap.get("created"):
            logger.info("生产引导管理员已创建 username=%s，首次登录必须改密", bootstrap.get("username"))
        await seed_service.ensure_capability_tools()
        await seed_service.ensure_ollama_provider()
    await _ensure_extension_defaults()
    # 本地模型运行时：已安装则探测；未运行且允许自动启动则拉起；失败只告警，不阻塞平台
    if settings.ollama_auto_start:
        try:
            ollama_status = await ollama_service.ensure_running()
            logger.info("Ollama 本地运行时 running=%s version=%s models=%d error=%s",
                        ollama_status.get("running"), ollama_status.get("version"),
                        len(ollama_status.get("models", [])), ollama_status.get("error", ""))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Ollama 运行时初始化失败: %s", exc)
    sync_task = None
    if settings.knowledge_auto_sync_worker:
        sync_task = asyncio.create_task(_knowledge_auto_sync_loop())
    observability_task = asyncio.create_task(_observability_loop())
    execution_task = None
    if settings.execution_worker_enabled:
        try:
            recovered = await agent_runtime.recover_stale_executions()
            logger.info("规划执行队列恢复完成 requeued=%s rebuilt=%s",
                        recovered.get("requeued"), recovered.get("rebuilt"))
        except Exception as exc:  # noqa: BLE001
            logger.warning("规划执行队列恢复失败（可能尚未执行 Alembic 迁移）: %s", exc)
        execution_task = asyncio.create_task(agent_runtime.execution_worker_loop())
    logger.info("应用启动完成 env=%s db=%s", settings.app_env, settings.database_url)
    try:
        yield
    finally:
        if execution_task:
            execution_task.cancel()
            try:
                await execution_task
            except asyncio.CancelledError:
                pass
        if sync_task:
            sync_task.cancel()
            try:
                await sync_task
            except asyncio.CancelledError:
                pass
        observability_task.cancel()
        try:
            await observability_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Security AI Management Platform API",
    openapi_url="/api/v1/openapi.json",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=[
        "Authorization", "Content-Type", "X-Request-ID", "X-Organization-ID",
        "Idempotency-Key", "Accept-Language",
    ],
)


@app.exception_handler(AppError)
async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "code": exc.code,
            "message": exc.message,
            "request_id": request.headers.get("X-Request-ID"),
            "details": exc.details,
            "meta": {"timestamp": datetime.now(timezone.utc).isoformat()},
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "code": "VALIDATION_ERROR",
            "message": "请求参数验证失败",
            "request_id": request.headers.get("X-Request-ID"),
            "details": {"errors": exc.errors()},
            "meta": {"timestamp": datetime.now(timezone.utc).isoformat()},
        },
    )


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("未处理异常: %s", exc)
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "code": "INTERNAL_ERROR",
            "message": "内部服务错误",
            "request_id": request.headers.get("X-Request-ID") or str(uuid.uuid4()),
            "meta": {"timestamp": datetime.now(timezone.utc).isoformat()},
        },
    )


app.include_router(api_router, prefix="/api/v1")


@app.middleware("http")
async def observability_middleware(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    duration = time.perf_counter() - started
    route = request.scope.get("route")
    path = getattr(route, "path", request.url.path)
    if path != "/metrics":
        metrics_service.incr("http_requests_total",
                             {"method": request.method, "path": path,
                              "status": str(response.status_code)})
        metrics_service.observe("http_request_duration", duration)
        if response.status_code >= 500:
            metrics_service.incr("http_errors_total", {"path": path})
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Request-ID",
                                request.headers.get("X-Request-ID") or str(uuid.uuid4()))
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security",
                                    "max-age=31536000; includeSubDomains")
    return response


@app.get("/metrics", include_in_schema=False)
async def metrics():
    return PlainTextResponse(metrics_service.render_prometheus(),
                             media_type="text/plain; version=0.0.4")


@app.get("/health/live", include_in_schema=False)
async def liveness():
    return {"status": "alive"}


@app.get("/health/ready", include_in_schema=False)
async def readiness():
    from sqlalchemy import text
    from app.core.database import AsyncSessionLocal
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        return JSONResponse(status_code=503, content={"status": "degraded", "database": "unavailable"})
    return {"status": "ready", "database": "ok"}
