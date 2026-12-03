"""授权服务：资产授权记录、范围与授权版本校验。

校验以数据库当前记录为准，不信任请求体传入的版本号；
每次任务审批/排队/执行前都必须重新校验状态、有效期、范围与版本。
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    authorization_revoked,
    authorization_version_changed,
    not_found,
    scope_denied,
)
from app.models.core import AuthorizationRecord

ALLOWED_OPERATIONS = {
    "configuration_review",
    "passive_analysis",
    "evidence_collection",
    "documentation_review",
    "defensive_assessment",
}


async def get_active_record(
    db: AsyncSession, organization_id: str, asset_id: str
) -> Optional[AuthorizationRecord]:
    result = await db.execute(
        select(AuthorizationRecord)
        .where(
            AuthorizationRecord.organization_id == organization_id,
            AuthorizationRecord.asset_id == asset_id,
            AuthorizationRecord.status == "active",
        )
        .order_by(AuthorizationRecord.authorization_version.desc())
    )
    return result.scalars().first()


async def verify_asset(
    db: AsyncSession,
    organization_id: str,
    asset_id: str,
    expected_version: Optional[int],
    operation: str,
) -> dict:
    record = await get_active_record(db, organization_id, asset_id)
    if record is None:
        raise authorization_revoked()

    now = datetime.now(timezone.utc)
    if record.expires_at is not None and record.expires_at.replace(tzinfo=timezone.utc) < now:
        raise authorization_revoked()

    if expected_version is not None and record.authorization_version != expected_version:
        raise authorization_version_changed()

    scope = record.operation_scope or []
    if operation not in ALLOWED_OPERATIONS or (scope and operation not in scope):
        raise scope_denied()

    return {
        "allowed": True,
        "authorization_version": record.authorization_version,
        "scope_valid": True,
        "authorization_status": record.status,
        "expires_at": record.expires_at,
        "policy_decision": "allow",
    }
