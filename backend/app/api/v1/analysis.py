"""AI 多模型分析 API：单模型、多模型、共识、复核与质量汇总。"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.extended import AIAnalysisResult, AIAnalysisRun
from app.services import ai_analysis_service

router = APIRouter(prefix="/ai/analysis", tags=["AI 分析"])


class AnalysisRequest(BaseModel):
    question: str = Field(min_length=2, max_length=8000)
    mode: str = Field(default="single", pattern="^(single|multi|consensus|review)$")
    task_type: str = "security_analysis"
    model_ids: Optional[list[str]] = None
    context: str = ""
    citations: list[dict] = []


@router.post("/run")
async def run(payload: AnalysisRequest,
              principal: dict = Depends(require_permission("ai.models.manage")),
              db: AsyncSession = Depends(get_db)):
    result = await ai_analysis_service.run_analysis(
        db, principal, payload.question, payload.mode, payload.task_type,
        payload.model_ids, payload.context, payload.citations,
    )
    await db.commit()
    return ok(result, message="分析完成；needs_review=true 时必须人工复核")


@router.get("/runs")
async def runs(limit: int = 50,
               principal: dict = Depends(require_permission("ai.models.manage")),
               db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(AIAnalysisRun).where(AIAnalysisRun.organization_id == principal["organization_id"])
        .order_by(AIAnalysisRun.started_at.desc()).limit(min(limit, 200))
    )).scalars().all()
    return ok([{"run_id": r.id, "mode": r.mode, "task_type": r.task_type,
                "status": r.status, "consensus_score": r.consensus_score,
                "needs_review": r.needs_review, "summary": r.summary[:1000],
                "citations": r.citations, "error": r.error,
                "started_at": r.started_at, "finished_at": r.finished_at} for r in rows])


@router.get("/runs/{run_id}/results")
async def run_results(run_id: str,
                      principal: dict = Depends(require_permission("ai.models.manage")),
                      db: AsyncSession = Depends(get_db)):
    run = (await db.execute(
        select(AIAnalysisRun).where(AIAnalysisRun.id == run_id,
                                    AIAnalysisRun.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if run is None:
        return ok({"run_id": run_id, "items": []})
    rows = (await db.execute(
        select(AIAnalysisResult).where(AIAnalysisResult.run_id == run_id)
        .order_by(AIAnalysisResult.created_at)
    )).scalars().all()
    return ok({"run_id": run.id, "mode": run.mode, "needs_review": run.needs_review,
               "items": [{"model_id": r.model_id, "status": r.status, "confidence": r.confidence,
                          "normalized": r.normalized, "duration_ms": r.duration_ms,
                          "input_tokens": r.input_tokens, "output_tokens": r.output_tokens,
                          "error": r.error} for r in rows]})


@router.get("/quality")
async def quality(principal: dict = Depends(require_permission("ai.models.manage")),
                  db: AsyncSession = Depends(get_db)):
    return ok(await ai_analysis_service.quality_summary(db, principal["organization_id"]))
