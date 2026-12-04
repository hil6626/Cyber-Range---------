"""供应链治理 API：第三方工具/服务清单、版本与完整性校验。"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.permissions import require_permission
from app.core.responses import ok
from app.services import audit_service, supply_chain_service

router = APIRouter(prefix="/supply-chain", tags=["供应链治理"])


class ComponentUpdate(BaseModel):
    version: str = ""
    latest_version: str = ""
    homepage: str = ""
    download_url: str = ""
    repository_url: str = ""
    sha256: str = ""
    license: str = ""
    dependencies: list = []
    supported_os: list = []
    required_privileges: list = []
    risk_level: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    install_status: str = ""
    update_status: str = ""
    enabled: bool = True
    config: dict = {}


class VerifyRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1000)


@router.get("")
async def list_components(principal: dict = Depends(require_permission("system.monitor.read")),
                          db: AsyncSession = Depends(get_db)):
    rows = await supply_chain_service.list_components(db, principal["organization_id"])
    return ok({"items": [supply_chain_service.component_dict(r) for r in rows],
               "total": len(rows),
               "ci_checks": ["Dependabot", "Trivy", "Gitleaks", "Semgrep", "CodeQL", "Syft", "Grype"],
               "note": "平台记录清单与结果；扫描由 CI 执行，未运行扫描时状态为 unknown。"})


@router.post("/bootstrap-defaults", status_code=201)
async def bootstrap(principal: dict = Depends(require_permission("system.supplychain.manage")),
                    db: AsyncSession = Depends(get_db)):
    created = await supply_chain_service.ensure_defaults(db, principal["organization_id"])
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "supplychain.defaults.created", "supply_chain", "defaults",
                               detail={"created": created})
    await db.commit()
    return ok({"created": created}, code="CREATED", message="已补齐第三方工具/服务清单模板")


@router.put("/{component_id}")
async def update(component_id: str, payload: ComponentUpdate,
                 principal: dict = Depends(require_permission("system.supplychain.manage")),
                 db: AsyncSession = Depends(get_db)):
    row = await supply_chain_service.get_component(db, principal["organization_id"], component_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(row, key, value)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "supplychain.component.updated", "supply_chain", row.id,
                               detail={"component_key": row.component_key, "version": row.version})
    await db.commit()
    return ok(supply_chain_service.component_dict(row), message="供应链组件已更新")


@router.post("/{component_id}/verify")
async def verify(component_id: str, payload: VerifyRequest,
                 principal: dict = Depends(require_permission("system.supplychain.manage")),
                 db: AsyncSession = Depends(get_db)):
    result = await supply_chain_service.verify_component(
        db, principal["organization_id"], component_id, payload.path)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "supplychain.component.verified", "supply_chain", component_id,
                               detail=result)
    await db.commit()
    return ok(result, message="哈希校验完成")
