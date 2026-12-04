"""外部安全连接器 API：注册、配置、健康检查、白名单操作执行与证据。"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.permissions import require_permission
from app.core.responses import ok
from app.services import audit_service, connector_service

router = APIRouter(prefix="/connectors", tags=["外部连接器"])


class ConnectorUpdate(BaseModel):
    name: Optional[str] = None
    base_url: Optional[str] = None
    health_path: Optional[str] = None
    auth_type: Optional[str] = Field(default=None, pattern="^(none|bearer|api_key|basic)$")
    credential_ref: Optional[str] = None
    required_permissions: Optional[list] = None
    supported_operations: Optional[list] = None
    input_schema: Optional[dict] = None
    output_schema: Optional[dict] = None
    timeout_seconds: Optional[int] = Field(default=None, ge=1, le=300)
    rate_limit_per_minute: Optional[int] = Field(default=None, ge=1, le=6000)
    enabled: Optional[bool] = None
    verify_tls: Optional[bool] = None
    config: Optional[dict] = None


class ConnectorExecuteRequest(BaseModel):
    operation: str = Field(min_length=1, max_length=100)
    path_params: dict = {}
    params: dict = {}
    body: dict = {}


@router.get("")
async def list_connectors(principal: dict = Depends(require_permission("system.monitor.read")),
                          db: AsyncSession = Depends(get_db)):
    rows = await connector_service.list_connectors(db, principal["organization_id"])
    return ok({"items": [connector_service.connector_dict(r) for r in rows],
               "total": len(rows),
               "boundary": "外部连接器默认只读；进程连接器必须登记可执行文件；所有调用留证据。"})


@router.post("/bootstrap-defaults", status_code=201)
async def bootstrap_defaults(principal: dict = Depends(require_permission("system.connectors.manage")),
                             db: AsyncSession = Depends(get_db)):
    created = await connector_service.ensure_builtin_connectors(db, principal["organization_id"])
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "connector.defaults.created", "connector", "builtin",
                               detail={"created": created})
    await db.commit()
    return ok({"created": created}, code="CREATED", message="已补齐内置连接器模板；默认未启用")


@router.get("/{connector_id}")
async def get_connector(connector_id: str,
                        principal: dict = Depends(require_permission("system.monitor.read")),
                        db: AsyncSession = Depends(get_db)):
    row = await connector_service.get_connector(db, principal["organization_id"], connector_id)
    return ok(connector_service.connector_dict(row))


@router.put("/{connector_id}")
async def update_connector(connector_id: str, payload: ConnectorUpdate,
                           principal: dict = Depends(require_permission("system.connectors.manage")),
                           db: AsyncSession = Depends(get_db)):
    row = await connector_service.get_connector(db, principal["organization_id"], connector_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(row, key, value)
    if row.auth_type != "none" and not row.credential_ref:
        # 允许先保存配置再补凭据；但明确标记不可用，避免误判为已联通
        row.status = "credential_missing"
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "connector.updated", "connector", row.id,
                               detail={"connector_key": row.connector_key,
                                       "enabled": row.enabled, "auth_type": row.auth_type})
    await db.commit()
    await db.refresh(row)
    return ok(connector_service.connector_dict(row), message="连接器配置已更新")


@router.post("/{connector_id}/health")
async def health(connector_id: str,
                 principal: dict = Depends(require_permission("system.connectors.execute")),
                 db: AsyncSession = Depends(get_db)):
    result = await connector_service.test_health(db, principal["organization_id"], connector_id)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "connector.health.checked", "connector", connector_id,
                               detail={"status": result.get("status")})
    await db.commit()
    return ok(result)


@router.post("/{connector_id}/execute")
async def execute(connector_id: str, payload: ConnectorExecuteRequest,
                  principal: dict = Depends(require_permission("system.connectors.execute")),
                  db: AsyncSession = Depends(get_db)):
    result = await connector_service.execute(
        db, principal, connector_id, payload.operation, payload.path_params,
        payload.params, payload.body,
    )
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "connector.executed", "connector", connector_id,
                               detail={"operation": payload.operation,
                                       "execution_id": result.get("execution_id"),
                                       "status": result.get("status")})
    await db.commit()
    return ok(result, message=f"连接器执行状态：{result['status']}")


@router.get("/{connector_id}/executions")
async def executions(connector_id: str, limit: int = Query(default=50, ge=1, le=500),
                     principal: dict = Depends(require_permission("system.monitor.read")),
                     db: AsyncSession = Depends(get_db)):
    rows = await connector_service.list_executions(db, principal["organization_id"],
                                                   connector_id, limit)
    return ok([{"execution_id": r.id, "connector_id": r.connector_id,
                "operation": r.operation, "status": r.status, "http_status": r.http_status,
                "duration_ms": r.duration_ms, "error_code": r.error_code,
                "evidence_id": r.evidence_id, "created_at": r.created_at} for r in rows])
