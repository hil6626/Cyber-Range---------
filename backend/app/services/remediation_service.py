"""修复任务与复测闭环服务。

流程：风险 → 修复任务（步骤/责任人/期限）→ 修复完成进入复测 → 复测结论
（通过：风险 resolved；未通过：风险 reopened 并记录残余风险）。
所有状态变更写入风险状态历史；蓝方只消费脱敏快照，不回写红方内部规划数据。
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, resource_conflict, validation_error
from app.models.blue import (
    REMEDIATION_STATUSES,
    RETEST_STATUSES,
    RemediationRecord,
    RetestRecord,
    RiskRecord,
    RiskStatusHistory,
)
from app.schemas.common import PaginationParams


async def _get_risk(db: AsyncSession, org_id: str, risk_id: str) -> RiskRecord:
    result = await db.execute(
        select(RiskRecord).where(RiskRecord.id == risk_id, RiskRecord.organization_id == org_id)
    )
    risk = result.scalar_one_or_none()
    if risk is None:
        raise not_found("风险")
    return risk


async def _set_risk_status(
    db: AsyncSession, risk: RiskRecord, target: str, actor_id: Optional[str], note: str = ""
) -> None:
    previous = risk.status
    risk.status = target
    db.add(RiskStatusHistory(
        risk_id=risk.id, previous_status=previous, current_status=target,
        actor_id=actor_id, note=note, created_at=datetime.now(timezone.utc),
    ))


# ---------- 修复任务 ----------

async def create_remediation(db: AsyncSession, principal: dict, payload: dict) -> RemediationRecord:
    org_id = principal["organization_id"]
    risk = await _get_risk(db, org_id, payload["risk_id"])

    steps = [s if isinstance(s, dict) else s.model_dump() for s in payload.get("steps", [])]
    record = RemediationRecord(
        organization_id=org_id,
        risk_id=risk.id,
        title=payload["title"],
        description=payload.get("description", ""),
        steps=steps,
        assignee_id=payload.get("assignee_id"),
        due_at=payload.get("due_at"),
        status="pending",
    )
    db.add(record)
    await db.flush()

    if risk.status in ("open", "acknowledged"):
        await _set_risk_status(db, risk, "in_remediation", principal["user_id"], "已创建修复任务")

    await db.commit()
    await db.refresh(record)
    return record


async def list_remediations(db: AsyncSession, org_id: str, params: PaginationParams):
    stmt = select(RemediationRecord).where(RemediationRecord.organization_id == org_id)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    stmt = stmt.order_by(RemediationRecord.created_at.desc()).offset(
        (params.page - 1) * params.page_size
    ).limit(params.page_size)
    result = await db.execute(stmt)
    return result.scalars().all(), total


async def get_remediation(db: AsyncSession, org_id: str, remediation_id: str) -> RemediationRecord:
    result = await db.execute(
        select(RemediationRecord).where(
            RemediationRecord.id == remediation_id,
            RemediationRecord.organization_id == org_id,
        )
    )
    record = result.scalar_one_or_none()
    if record is None:
        raise not_found("修复任务")
    return record


async def update_remediation_status(
    db: AsyncSession, principal: dict, remediation_id: str, status: str,
    note: str = "", residual_risk: str = "",
) -> RemediationRecord:
    if status not in REMEDIATION_STATUSES:
        raise validation_error("修复任务状态无效")
    record = await get_remediation(db, principal["organization_id"], remediation_id)

    record.status = status
    if residual_risk:
        record.residual_risk = residual_risk
    if status == "completed":
        record.completed_at = datetime.now(timezone.utc)

    risk = await _get_risk(db, record.organization_id, record.risk_id)
    if status == "completed":
        await _set_risk_status(db, risk, "retesting", principal["user_id"], note or "修复完成，待复测")
    elif status == "cannot_fix":
        await _set_risk_status(db, risk, "reopened", principal["user_id"], note or "无法按方案修复")

    await db.commit()
    await db.refresh(record)
    return record


# ---------- 复测 ----------

async def create_retest(db: AsyncSession, principal: dict, payload: dict) -> RetestRecord:
    org_id = principal["organization_id"]
    risk = await _get_risk(db, org_id, payload["risk_id"])

    remediation_id = payload.get("remediation_id")
    if remediation_id:
        rem = await get_remediation(db, org_id, remediation_id)
        if rem.risk_id != risk.id:
            raise resource_conflict("修复任务与风险不匹配")

    record = RetestRecord(
        organization_id=org_id,
        risk_id=risk.id,
        remediation_id=remediation_id,
        status="pending",
        result_summary=payload.get("result_summary", ""),
        evidence_ids=payload.get("evidence_ids", []),
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    return record


async def list_retests(db: AsyncSession, org_id: str, params: PaginationParams):
    stmt = select(RetestRecord).where(RetestRecord.organization_id == org_id)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    stmt = stmt.order_by(RetestRecord.created_at.desc()).offset(
        (params.page - 1) * params.page_size
    ).limit(params.page_size)
    result = await db.execute(stmt)
    return result.scalars().all(), total


async def get_retest(db: AsyncSession, org_id: str, retest_id: str) -> RetestRecord:
    result = await db.execute(
        select(RetestRecord).where(
            RetestRecord.id == retest_id, RetestRecord.organization_id == org_id,
        )
    )
    record = result.scalar_one_or_none()
    if record is None:
        raise not_found("复测记录")
    return record


async def decide_retest(
    db: AsyncSession, principal: dict, retest_id: str, conclusion: str,
    note: str = "", residual_risk: str = "",
) -> RetestRecord:
    if conclusion not in ("passed", "failed"):
        raise validation_error("复测结论无效")
    record = await get_retest(db, principal["organization_id"], retest_id)
    if record.status not in ("pending", "approved", "running"):
        raise resource_conflict("当前复测状态不可给出结论")

    record.conclusion = conclusion
    record.status = "passed" if conclusion == "passed" else "failed"
    record.residual_risk = residual_risk
    record.approver_id = principal["user_id"]
    record.submitted_at = datetime.now(timezone.utc)

    risk = await _get_risk(db, record.organization_id, record.risk_id)
    if conclusion == "passed":
        await _set_risk_status(db, risk, "resolved", principal["user_id"], note or "复测通过")
    else:
        await _set_risk_status(db, risk, "reopened", principal["user_id"], note or "复测未通过，存在绕过/残余风险")

    await db.commit()
    await db.refresh(record)
    return record
