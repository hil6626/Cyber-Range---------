"""风险服务：经审核的风险投影、状态流转与历史；蓝方只消费脱敏快照。"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, validation_error
from app.models.blue import (
    REMEDIATION_STATUSES,
    RISK_SEVERITIES,
    RISK_STATUSES,
    RiskRecord,
    RiskStatusHistory,
)
from app.schemas.common import PaginationParams


async def project_risk(db: AsyncSession, principal: dict, payload: dict) -> RiskRecord:
    severity = payload.get("severity", "medium")
    if severity not in RISK_SEVERITIES:
        raise validation_error("风险等级无效")
    # 蓝方可见快照仅保留经过筛选的字段，不写入红方内部规划/凭据/环境数据
    snapshot = {
        "title": payload.get("title", ""),
        "category": payload.get("category", "configuration"),
        "description": payload.get("description", "")[:2000],
    }
    risk = RiskRecord(
        organization_id=principal["organization_id"],
        title=payload.get("title", "未命名风险"),
        severity=severity,
        category=payload.get("category", "configuration"),
        asset_id=payload.get("asset_id"),
        description=payload.get("description", ""),
        evidence_ids=payload.get("evidence_ids", []),
        source=payload.get("source", "approved_assessment"),
        status="open",
        summary_snapshot=snapshot,
    )
    db.add(risk)
    await db.flush()
    db.add(RiskStatusHistory(
        risk_id=risk.id, previous_status="", current_status="open",
        actor_id=principal["user_id"], created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    await db.refresh(risk)
    return risk


async def list_risks(db: AsyncSession, organization_id: str, params: PaginationParams):
    stmt = select(RiskRecord).where(RiskRecord.organization_id == organization_id)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    stmt = stmt.order_by(RiskRecord.created_at.desc()).offset((params.page - 1) * params.page_size).limit(params.page_size)
    result = await db.execute(stmt)
    return result.scalars().all(), total


async def get_risk(db: AsyncSession, organization_id: str, risk_id: str) -> RiskRecord:
    result = await db.execute(
        select(RiskRecord).where(RiskRecord.id == risk_id, RiskRecord.organization_id == organization_id)
    )
    risk = result.scalar_one_or_none()
    if risk is None:
        raise not_found("风险")
    return risk


async def update_status(db: AsyncSession, principal: dict, risk_id: str, status: str, note: str = "") -> RiskRecord:
    if status not in RISK_STATUSES:
        raise validation_error("风险状态无效")
    risk = await get_risk(db, principal["organization_id"], risk_id)
    previous = risk.status
    risk.status = status
    db.add(RiskStatusHistory(
        risk_id=risk.id, previous_status=previous, current_status=status,
        actor_id=principal["user_id"], note=note, created_at=datetime.now(timezone.utc),
    ))
    await db.commit()
    await db.refresh(risk)
    return risk
