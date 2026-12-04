"""蓝方操作台 API：风险、修复任务、复测闭环。蓝方仅消费经筛选的脱敏风险快照。"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok, paginated
from app.models.blue import RemediationRecord, RetestRecord, RiskRecord
from app.models.red import Asset, EvidenceRecord
from app.schemas.common import PaginationParams
from app.schemas.domain import RiskCreate, RiskStatusUpdate
from app.schemas.remediation import (
    RemediationCreate,
    RemediationStatusUpdate,
    RetestCreate,
    RetestDecision,
)
from app.services import agent_runtime, agent_service, remediation_service, risk_service
from app.api.deps import pagination_params

router = APIRouter(prefix="/blue", tags=["蓝方操作台"])
# 字面路径兼容：POST /api/v1/recheck/start
recheck_router = APIRouter(prefix="/recheck", tags=["蓝方复测（兼容别名）"])


@recheck_router.post("/start", status_code=202)
async def start_recheck(payload: dict,
                        principal: dict = Depends(require_permission("blue.retests.manage")),
                        db: AsyncSession = Depends(get_db)):
    """复测复用 Agent 规划器与工具执行器；只针对已授权资产，不绕过审批与熔断。"""
    risk_id = (payload or {}).get("risk_id")
    if not risk_id:
        return ok({"error": "risk_id 必填"}, code="VALIDATION_ERROR")
    risk = (await db.execute(
        select(RiskRecord).where(RiskRecord.id == risk_id,
                                 RiskRecord.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if risk is None:
        return ok({"error": "风险不存在"}, code="RESOURCE_NOT_FOUND")
    if not risk.asset_id:
        return ok({"error": "该风险未关联资产，无法复测"}, code="VALIDATION_ERROR")
    plan = await agent_service.create_preview(db, principal, {
        "name": f"复测：{risk.title}"[:160],
        "objective": f"针对风险 {risk.id}（{risk.title}）执行复测，验证修复是否生效",
        "asset_ids": [risk.asset_id],
        "task_type": "configuration_review",
        "authorization_version": 1,
        "constraints": {"max_retry": 1, "auto_prune": True,
                        "require_human_approval": False, "non_intrusive_only": True},
    }, None)
    await agent_service.approve_plan(db, plan.id, principal, plan.version, "蓝方复测自动审批")
    await agent_runtime.start_plan(db, plan.id, principal)
    return ok({"plan_id": plan.id, "risk_id": risk.id, "status": "running"},
              code="ACCEPTED", message="复测任务已进入 Agent 执行队列")


@router.get("/overview")
async def overview(principal: dict = Depends(require_permission("blue.risks.read")),
                   db: AsyncSession = Depends(get_db)):
    org_id = principal["organization_id"]
    rows = (await db.execute(
        select(RiskRecord.severity, RiskRecord.status, func.count())
        .where(RiskRecord.organization_id == org_id)
        .group_by(RiskRecord.severity, RiskRecord.status)
    )).all()
    by_severity = {}
    by_status = {}
    for severity, status, count in rows:
        by_severity[severity] = by_severity.get(severity, 0) + count
        by_status[status] = by_status.get(status, 0) + count
    total = sum(by_severity.values())

    since = datetime.now(timezone.utc) - timedelta(days=14)
    trend_rows = (await db.execute(
        select(func.date(RiskRecord.created_at), func.count())
        .where(RiskRecord.organization_id == org_id, RiskRecord.created_at >= since)
        .group_by(func.date(RiskRecord.created_at))
        .order_by(func.date(RiskRecord.created_at))
    )).all()
    trend = [{"date": str(day), "count": count} for day, count in trend_rows]

    open_remediations = await db.scalar(
        select(func.count()).select_from(RemediationRecord)
        .where(RemediationRecord.organization_id == org_id,
               RemediationRecord.status.in_(["pending", "in_progress"]))
    )
    retest_total = await db.scalar(
        select(func.count()).select_from(RetestRecord)
        .where(RetestRecord.organization_id == org_id)
    )
    retest_passed = await db.scalar(
        select(func.count()).select_from(RetestRecord)
        .where(RetestRecord.organization_id == org_id, RetestRecord.conclusion == "resolved")
    )
    top_assets = (await db.execute(
        select(Asset.name, func.count(RiskRecord.id))
        .join(RiskRecord, RiskRecord.asset_id == Asset.id, isouter=True)
        .where(Asset.organization_id == org_id)
        .group_by(Asset.name)
        .order_by(func.count(RiskRecord.id).desc())
        .limit(5)
    )).all()
    return ok({
        "total": total, "by_severity": by_severity, "by_status": by_status,
        "open_remediations": open_remediations or 0,
        "retest_pass_rate": round((retest_passed or 0) / retest_total, 3) if retest_total else None,
        "trend": trend,
        "top_assets": [{"name": name, "risks": count} for name, count in top_assets],
    })


# ---------- 风险 ----------

@router.get("/risks")
async def list_risks(principal: dict = Depends(require_permission("blue.risks.read")),
                     db: AsyncSession = Depends(get_db),
                     status: Optional[str] = Query(default=None),
                     severity: Optional[str] = Query(default=None),
                     asset_id: Optional[str] = Query(default=None),
                     params: PaginationParams = Depends(pagination_params)):
    stmt = select(RiskRecord).where(RiskRecord.organization_id == principal["organization_id"])
    if status:
        stmt = stmt.where(RiskRecord.status == status)
    if severity:
        stmt = stmt.where(RiskRecord.severity == severity)
    if asset_id:
        stmt = stmt.where(RiskRecord.asset_id == asset_id)
    total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = (await db.execute(stmt.order_by(RiskRecord.created_at.desc())
                             .offset((params.page - 1) * params.page_size)
                             .limit(params.page_size))).scalars().all()
    return paginated([{
        "id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
        "asset_id": r.asset_id, "status": r.status, "source": r.source,
        "created_at": r.created_at, "evidence_count": len(r.evidence_ids or []),
    } for r in rows], params.page, params.page_size, total)


@router.get("/risks/{risk_id}")
async def get_risk(risk_id: str, principal: dict = Depends(require_permission("blue.risks.read")),
                   db: AsyncSession = Depends(get_db)):
    r = await risk_service.get_risk(db, principal["organization_id"], risk_id)
    remediations = (await db.execute(
        select(RemediationRecord).where(RemediationRecord.risk_id == r.id)
    )).scalars().all()
    retests = (await db.execute(
        select(RetestRecord).where(RetestRecord.risk_id == r.id)
    )).scalars().all()
    evidence = []
    if r.evidence_ids:
        rows = (await db.execute(
            select(EvidenceRecord).where(EvidenceRecord.id.in_(r.evidence_ids))
        )).scalars().all()
        evidence = [{"id": e.id, "title": e.title, "sha256": e.sha256,
                     "verify_status": e.verify_status} for e in rows]
    return ok({
        "id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
        "asset_id": r.asset_id, "status": r.status, "description": r.description,
        "evidence_ids": r.evidence_ids, "summary_snapshot": r.summary_snapshot,
        "created_at": r.created_at, "remediations": [_remediation_dict(x) for x in remediations],
        "retests": [_retest_dict(x) for x in retests], "evidence": evidence,
    })


@router.post("/risks", status_code=201)
async def project_risk(payload: RiskCreate, principal: dict = Depends(get_current_principal),
                      db: AsyncSession = Depends(get_db)):
    r = await risk_service.project_risk(db, principal, payload.model_dump())
    return ok({"id": r.id, "status": r.status}, code="CREATED", message="风险已登记")


@router.patch("/risks/{risk_id}/status")
async def update_status(risk_id: str, payload: RiskStatusUpdate,
                        principal: dict = Depends(require_permission("blue.remediations.manage")),
                        db: AsyncSession = Depends(get_db)):
    r = await risk_service.update_status(db, principal, risk_id, payload.status, payload.note)
    return ok({"id": r.id, "status": r.status})


# ---------- 修复任务 ----------

def _remediation_dict(r) -> dict:
    return {
        "id": r.id, "risk_id": r.risk_id, "title": r.title, "status": r.status,
        "assignee_id": r.assignee_id, "description": r.description, "steps": r.steps,
        "residual_risk": r.residual_risk, "due_at": r.due_at, "completed_at": r.completed_at,
        "created_at": r.created_at,
    }


@router.get("/remediations")
async def list_remediations(principal: dict = Depends(require_permission("blue.remediations.manage")),
                            db: AsyncSession = Depends(get_db),
                            params: PaginationParams = Depends(pagination_params)):
    items, total = await remediation_service.list_remediations(db, principal["organization_id"], params)
    return paginated([_remediation_dict(r) for r in items], params.page, params.page_size, total)


@router.post("/remediations", status_code=201)
async def create_remediation(payload: RemediationCreate,
                             principal: dict = Depends(require_permission("blue.remediations.manage")),
                             db: AsyncSession = Depends(get_db)):
    r = await remediation_service.create_remediation(db, principal, payload.model_dump())
    return ok(_remediation_dict(r), code="CREATED", message="修复任务已创建")


@router.get("/remediations/{remediation_id}")
async def get_remediation(remediation_id: str,
                          principal: dict = Depends(require_permission("blue.remediations.manage")),
                          db: AsyncSession = Depends(get_db)):
    r = await remediation_service.get_remediation(db, principal["organization_id"], remediation_id)
    return ok(_remediation_dict(r))


@router.patch("/remediations/{remediation_id}/status")
async def update_remediation(remediation_id: str, payload: RemediationStatusUpdate,
                             principal: dict = Depends(require_permission("blue.remediations.manage")),
                             db: AsyncSession = Depends(get_db)):
    r = await remediation_service.update_remediation_status(
        db, principal, remediation_id, payload.status, payload.note, payload.residual_risk
    )
    return ok(_remediation_dict(r), message="修复任务状态已更新")


# ---------- 复测 ----------

def _retest_dict(r) -> dict:
    return {
        "id": r.id, "risk_id": r.risk_id, "remediation_id": r.remediation_id,
        "status": r.status, "conclusion": r.conclusion, "result_summary": r.result_summary,
        "residual_risk": r.residual_risk, "evidence_ids": r.evidence_ids,
        "submitted_at": r.submitted_at, "created_at": r.created_at,
    }


@router.get("/retests")
async def list_retests(principal: dict = Depends(require_permission("blue.retests.manage")),
                       db: AsyncSession = Depends(get_db),
                       params: PaginationParams = Depends(pagination_params)):
    items, total = await remediation_service.list_retests(db, principal["organization_id"], params)
    return paginated([_retest_dict(r) for r in items], params.page, params.page_size, total)


@router.post("/retests", status_code=201)
async def create_retest(payload: RetestCreate,
                        principal: dict = Depends(require_permission("blue.retests.manage")),
                        db: AsyncSession = Depends(get_db)):
    r = await remediation_service.create_retest(db, principal, payload.model_dump())
    return ok(_retest_dict(r), code="CREATED", message="复测记录已创建")


@router.get("/retests/{retest_id}")
async def get_retest(retest_id: str, principal: dict = Depends(require_permission("blue.retests.manage")),
                     db: AsyncSession = Depends(get_db)):
    r = await remediation_service.get_retest(db, principal["organization_id"], retest_id)
    return ok(_retest_dict(r))


@router.post("/retests/{retest_id}/decision")
async def decide_retest(retest_id: str, payload: RetestDecision,
                        principal: dict = Depends(require_permission("blue.retests.manage")),
                        db: AsyncSession = Depends(get_db)):
    r = await remediation_service.decide_retest(
        db, principal, retest_id, payload.conclusion, payload.note, payload.residual_risk
    )
    return ok(_retest_dict(r), message="复测结论已登记")


@router.get("/reports")
async def list_blue_reports(principal: dict = Depends(require_permission("blue.reports.export")),
                            db: AsyncSession = Depends(get_db)):
    from app.models.red import ReportExport
    rows = (await db.execute(
        select(ReportExport).where(ReportExport.organization_id == principal["organization_id"])
        .order_by(ReportExport.created_at.desc()).limit(200)
    )).scalars().all()
    return ok([{"report_id": r.id, "report_type": r.report_type, "format": r.format,
                "status": r.status, "size_bytes": r.size_bytes,
                "created_at": r.created_at} for r in rows])

