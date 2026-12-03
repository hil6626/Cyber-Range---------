"""FastAPI 应用入口。"""
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.router import api_router
from app.core.config import settings
from app.core.exceptions import AppError
from app.core.logging import logger
from app.services import seed_service


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 本地演示：建表 + 种子数据；生产由 Alembic 迁移与独立初始化流程完成
    await seed_service.create_schema_local()
    await seed_service.seed_if_empty()
    logger.info("应用启动完成 env=%s db=%s", settings.app_env, settings.database_url)
    yield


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


@app.get("/health/live", include_in_schema=False)
async def liveness():
    return {"status": "alive"}


@app.get("/health/ready", include_in_schema=False)
async def readiness():
    return {"status": "ready"}
