"""资产服务：授权范围内资产读写与分页。"""
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found
from app.models.red import Asset
from app.schemas.common import PaginationParams


async def list_assets(db: AsyncSession, organization_id: str, params: PaginationParams):
    stmt = select(Asset).where(Asset.organization_id == organization_id)
    if params.keyword:
        stmt = stmt.where(Asset.name.ilike(f"%{params.keyword}%"))
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    stmt = stmt.order_by(Asset.created_at.desc()).offset((params.page - 1) * params.page_size).limit(params.page_size)
    result = await db.execute(stmt)
    return result.scalars().all(), total


async def get_asset(db: AsyncSession, organization_id: str, asset_id: str) -> Asset:
    result = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.organization_id == organization_id)
    )
    asset = result.scalar_one_or_none()
    if asset is None:
        raise not_found("资产")
    return asset


async def create_asset(db: AsyncSession, organization_id: str, data: dict, created_by: Optional[str]) -> Asset:
    asset = Asset(organization_id=organization_id, **data)
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset
