"""蓝方操作台 API：风险、修复任务、复测闭环。蓝方仅消费经筛选的脱敏风险快照。"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok, paginated
from app.schemas.common import PaginationParams
from app.schemas.domain import RiskCreate, RiskStatusUpdate
from app.schemas.remediation import (
    RemediationCreate,
    RemediationStatusUpdate,
    RetestCreate,
    RetestDecision,
)
from app.services import risk_service, remediation_service
from app.api.deps import pagination_params

router = APIRouter(prefix="/blue", tags=["蓝方操作台"])


# ---------- 风险 ----------

@router.get("/risks")
async def list_risks(principal: dict = Depends(require_permission("blue.risks.read")),
                     db: AsyncSession = Depends(get_db),
                     params: PaginationParams = Depends(pagination_params)):
    risks, total = await risk_service.list_risks(db, principal["organization_id"], params)
    return paginated([{
        "id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
        "asset_id": r.asset_id, "status": r.status, "source": r.source,
    } for r in risks], params.page, params.page_size, total)


@router.get("/risks/{risk_id}")
async def get_risk(risk_id: str, principal: dict = Depends(require_permission("blue.risks.read")),
                   db: AsyncSession = Depends(get_db)):
    r = await risk_service.get_risk(db, principal["organization_id"], risk_id)
    return ok({
        "id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
        "asset_id": r.asset_id, "status": r.status, "description": r.description,
        "evidence_ids": r.evidence_ids, "summary_snapshot": r.summary_snapshot,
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
