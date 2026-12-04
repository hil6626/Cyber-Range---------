"""授权服务：资产授权记录、范围与授权版本校验。

校验以数据库当前记录为准，不信任请求体传入的版本号；
每次任务审批/排队/执行前都必须重新校验状态、有效期、范围与版本。

v3 起操作类型与任务类型解耦：任务类型通过 SCOPE_ALIASES 映射到可接受的
授权 scope，旧授权记录只要包含任一兼容 scope 即可继续使用；主动验证类
（CONTROLLED）必须显式授权 active_validation / behavior_simulation。
"""
from datetime import datetime, timezone
from typing import Optional, Set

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
    # 只读 / 防御性
    "configuration_review",
    "passive_analysis",
    "evidence_collection",
    "documentation_review",
    "defensive_assessment",
    # 主动但非破坏（CONTROLLED）
    "active_validation",
    "asset_discovery",
    "behavior_simulation",
    "regression_retest",
    # 取证
    "forensics",
}

# 任务类型 -> 可接受的授权 scope（任一命中）
SCOPE_ALIASES = {
    "asset_discovery": {"passive_analysis", "asset_discovery", "active_validation"},
    "service_fingerprint": {"passive_analysis", "configuration_review", "active_validation"},
    "web_auth_check": {"configuration_review", "passive_analysis", "active_validation"},
    "sample_static_analysis": {"passive_analysis", "evidence_collection", "active_validation"},
    "log_integrity_check": {"evidence_collection", "forensics", "configuration_review"},
    "persistence_audit": {"configuration_review", "passive_analysis", "active_validation"},
    "network_posture": {"passive_analysis", "configuration_review", "active_validation"},
    "credential_hygiene": {"evidence_collection", "configuration_review", "passive_analysis"},
    "network_segment_check": {"active_validation"},
    "vuln_assessment": {"configuration_review", "active_validation"},
    "web_security_check": {"active_validation", "configuration_review"},
    "behavior_simulation": {"behavior_simulation", "active_validation"},
    "c2_simulation": {"behavior_simulation", "active_validation"},
    "edr_validation": {"forensics", "evidence_collection", "configuration_review"},
    "regression_retest": {"active_validation", "configuration_review"},
    "configuration_review": {"configuration_review", "passive_analysis", "active_validation"},
    "passive_analysis": {"passive_analysis", "configuration_review", "active_validation"},
    "defensive_assessment": {"configuration_review", "passive_analysis", "active_validation"},
    "evidence_collection": {"evidence_collection", "passive_analysis", "configuration_review"},
}


def accepted_scopes(operation: str) -> Set[str]:
    return SCOPE_ALIASES.get(operation, {operation})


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

    scope = set(record.operation_scope or [])
    acceptable = accepted_scopes(operation)
    # 空 scope 视为未授权任何操作；必须显式授权才能执行
    if (operation not in ALLOWED_OPERATIONS and operation not in SCOPE_ALIASES) or not scope or not (scope & acceptable):
        raise scope_denied()

    return {
        "allowed": True,
        "authorization_version": record.authorization_version,
        "scope_valid": True,
        "authorization_status": record.status,
        "expires_at": record.expires_at,
        "operation": operation,
        "matched_scopes": sorted(scope & acceptable),
        "policy_decision": "allow",
    }
