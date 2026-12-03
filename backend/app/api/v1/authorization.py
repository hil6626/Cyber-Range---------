"""授权中心 API：授权记录、范围、版本与执行前校验。"""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.core import AuthorizationRecord
from app.schemas.domain import AuthorizationVerifyRequest
from app.services import authorization_service

router = APIRouter(prefix="/authorization", tags=["授权中心"])


@router.get("/records")
async def list_records(principal: dict = Depends(require_permission("system.authorization.manage")),
                       db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AuthorizationRecord)
        .where(AuthorizationRecord.organization_id == principal["organization_id"])
        .order_by(desc(AuthorizationRecord.authorization_version))
    )
    records = result.scalars().all()
    return ok([{
        "id": r.id, "asset_id": r.asset_id, "status": r.status,
        "authorization_version": r.authorization_version,
        "operation_scope": r.operation_scope, "expires_at": r.expires_at,
    } for r in records])


@router.post("/records", status_code=201)
async def create_record(
    payload: dict,
    principal: dict = Depends(require_permission("system.authorization.manage")),
    db: AsyncSession = Depends(get_db),
):
    asset_id = payload["asset_id"]
    record = AuthorizationRecord(
        organization_id=principal["organization_id"],
        asset_id=asset_id,
        authorized_by=principal["user_id"],
        status="active",
        authorization_version=1,
        operation_scope=payload.get("operation_scope", ["configuration_review"]),
        valid_from=datetime.now(timezone.utc),
        expires_at=payload.get("expires_at"),
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    return ok({"id": record.id, "authorization_version": record.authorization_version},
              code="CREATED", message="授权已登记")


@router.post("/verify")
async def verify(
    payload: AuthorizationVerifyRequest,
    principal: dict = Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
):
    result = await authorization_service.verify_asset(
        db, principal["organization_id"], payload.asset_id,
        payload.authorization_version, payload.operation,
    )
    return ok(result)


@router.get("/versions/{asset_id}")
async def version(asset_id: str, principal: dict = Depends(get_current_principal),
                  db: AsyncSession = Depends(get_db)):
    record = await authorization_service.get_active_record(db, principal["organization_id"], asset_id)
    if record is None:
        return ok({"asset_id": asset_id, "authorization_version": None, "status": "none"})
    return ok({"asset_id": asset_id, "authorization_version": record.authorization_version,
               "status": record.status, "expires_at": record.expires_at})


@router.get("/scopes")
async def scopes(principal: dict = Depends(get_current_principal)):
    return ok({"allowed_operations": sorted(authorization_service.ALLOWED_OPERATIONS)})
