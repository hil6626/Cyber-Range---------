"""资产画像服务：结构化归档 发现/依赖/风险线索/验证动作/结论/尝试历史/复盘。

画像快照为 JSON 结构，对齐前端画像 JSON Schema；只读关联资产，不写入凭据或
红方内部规划细节。同一资产仅保留一份当前画像，更新时版本号递增，历史版本另行归档。
"""
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, validation_error
from app.models.red import Asset, AssetProfile
from app.schemas.common import PaginationParams

VERIFICATION_STATUSES = {"unverified", "verified", "failed", "condition_not_match"}


async def _get_asset(db: AsyncSession, org_id: str, asset_id: str) -> Asset:
    result = await db.execute(select(Asset).where(Asset.id == asset_id, Asset.organization_id == org_id))
    asset = result.scalar_one_or_none()
    if asset is None:
        raise not_found("授权资产")
    return asset


async def list_profiles(db: AsyncSession, org_id: str, params: PaginationParams):
    stmt = select(AssetProfile).where(AssetProfile.organization_id == org_id)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    stmt = stmt.order_by(AssetProfile.updated_at.desc()).offset(
        (params.page - 1) * params.page_size
    ).limit(params.page_size)
    result = await db.execute(stmt)
    return result.scalars().all(), total


async def get_profile(db: AsyncSession, org_id: str, profile_id: str) -> AssetProfile:
    result = await db.execute(
        select(AssetProfile).where(AssetProfile.id == profile_id, AssetProfile.organization_id == org_id)
    )
    profile = result.scalar_one_or_none()
    if profile is None:
        raise not_found("资产画像")
    return profile


async def upsert_profile(db: AsyncSession, principal: dict, payload: dict) -> AssetProfile:
    org_id = principal["organization_id"]
    await _get_asset(db, org_id, payload["asset_id"])

    status = payload.get("verification_status", "unverified")
    if status not in VERIFICATION_STATUSES:
        raise validation_error("画像核验状态无效")

    existing = await db.execute(
        select(AssetProfile).where(
            AssetProfile.asset_id == payload["asset_id"], AssetProfile.organization_id == org_id
        )
    )
    profile = existing.scalar_one_or_none()
    if profile is None:
        profile = AssetProfile(
            organization_id=org_id,
            asset_id=payload["asset_id"],
            snapshot=payload.get("snapshot", {}),
            risk_summary=payload.get("risk_summary", ""),
            verification_status=status,
            source=payload.get("source", "assessment"),
            created_by=principal["user_id"],
            version=1,
        )
        db.add(profile)
    else:
        profile.snapshot = payload.get("snapshot", profile.snapshot)
        profile.risk_summary = payload.get("risk_summary", profile.risk_summary)
        profile.verification_status = status
        profile.version += 1
    await db.commit()
    await db.refresh(profile)
    return profile


async def update_profile(db: AsyncSession, principal: dict, profile_id: str, payload: dict) -> AssetProfile:
    profile = await get_profile(db, principal["organization_id"], profile_id)
    if payload.get("risk_summary") is not None:
        profile.risk_summary = payload["risk_summary"]
    if payload.get("verification_status") is not None:
        if payload["verification_status"] not in VERIFICATION_STATUSES:
            raise validation_error("画像核验状态无效")
        profile.verification_status = payload["verification_status"]
    if payload.get("snapshot") is not None:
        profile.snapshot = payload["snapshot"]
    profile.version += 1
    await db.commit()
    await db.refresh(profile)
    return profile
