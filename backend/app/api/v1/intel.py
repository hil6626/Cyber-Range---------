"""多源知识情报 API：源管理、同步、审核、索引与 RAG 质量评估。"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import not_found
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.extended import RagEvalCase, RagEvalRun
from app.services import (
    audit_service,
    knowledge_connector_service,
    rag_eval_service,
    rag_service,
)

router = APIRouter(prefix="/knowledge", tags=["多源知识情报"])


class SourceUpdate(BaseModel):
    enabled: Optional[bool] = None
    sync_mode: Optional[str] = Field(default=None, pattern="^(full|incremental|query)$")
    interval_minutes: Optional[int] = Field(default=None, ge=5, le=525600)
    base_url: Optional[str] = None
    auth_type: Optional[str] = Field(default=None, pattern="^(none|bearer|api_key|basic)$")
    credential_ref: Optional[str] = None
    config: Optional[dict] = None


class ItemReview(BaseModel):
    decision: str = Field(pattern="^(approved|rejected|withdrawn|pending)$")
    comment: str = ""


class EvalRunRequest(BaseModel):
    limit: int = Field(default=200, ge=1, le=500)
    case_keys: Optional[list[str]] = None


@router.get("/sources")
async def list_sources(principal: dict = Depends(require_permission("ai.knowledge.read")),
                       db: AsyncSession = Depends(get_db)):
    rows = await knowledge_connector_service.list_sources(db, principal["organization_id"])
    return ok({"items": [knowledge_connector_service.source_dict(r) for r in rows],
               "total": len(rows),
               "boundary": "默认只同步官方公开源；需要凭据的源必须通过保险箱引用，不写入明文。"})


@router.post("/sources/bootstrap-defaults", status_code=201)
async def bootstrap_sources(principal: dict = Depends(require_permission("ai.knowledge.sync")),
                            db: AsyncSession = Depends(get_db)):
    created = await knowledge_connector_service.ensure_defaults(db, principal["organization_id"])
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.sources.bootstrap", "knowledge_source", "defaults",
                               detail={"created": created})
    await db.commit()
    return ok({"created": created}, code="CREATED",
              message="已补齐 NVD/KEV/CVE/OSV/CWE/CAPEC/ATT&CK/D3FEND/GitHub/MSRC 模板")


@router.put("/sources/{source_id}")
async def update_source(source_id: str, payload: SourceUpdate,
                        principal: dict = Depends(require_permission("ai.knowledge.sync")),
                        db: AsyncSession = Depends(get_db)):
    row = await knowledge_connector_service.get_source(db, principal["organization_id"], source_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(row, key, value)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.source.updated", "knowledge_source", row.id,
                               detail={"source_key": row.source_key, "enabled": row.enabled})
    await db.commit()
    return ok(knowledge_connector_service.source_dict(row), message="知识源配置已更新")


@router.post("/sources/{source_id}/sync")
async def sync_source(source_id: str,
                      principal: dict = Depends(require_permission("ai.knowledge.sync")),
                      db: AsyncSession = Depends(get_db)):
    result = await knowledge_connector_service.sync_source(db, principal["organization_id"],
                                                           source_id, principal["user_id"])
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.source.synced", "knowledge_source", source_id,
                               detail={"fetched": result.get("fetched"),
                                       "created": result.get("created"),
                                       "updated": result.get("updated")})
    await db.commit()
    return ok(result, message="同步完成；新条目进入 pending 审核，不直接进入生产检索")


@router.get("/items")
async def list_items(source_id: Optional[str] = None, review_status: Optional[str] = None,
                     q: Optional[str] = None, limit: int = Query(default=100, ge=1, le=500),
                     principal: dict = Depends(require_permission("ai.knowledge.read")),
                     db: AsyncSession = Depends(get_db)):
    rows = await knowledge_connector_service.list_items(
        db, principal["organization_id"], source_id, review_status, q, limit)
    return ok([{"id": r.id, "source_id": r.source_id, "external_id": r.external_id,
                "item_type": r.item_type, "title": r.title, "summary": r.summary,
                "url": r.url, "severity": r.severity, "cvss_score": r.cvss_score,
                "published_at": r.published_at, "review_status": r.review_status,
                "license": r.license, "cve_ids": r.cve_ids, "cwe_ids": r.cwe_ids,
                "tags": r.tags, "index_status": r.index_status,
                "content_hash": r.content_hash} for r in rows])


@router.put("/items/{item_id}/review")
async def review_item(item_id: str, payload: ItemReview,
                      principal: dict = Depends(require_permission("ai.knowledge.review")),
                      db: AsyncSession = Depends(get_db)):
    item = await knowledge_connector_service.review_item(
        db, principal["organization_id"], item_id, payload.decision, principal["user_id"],
        payload.comment)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.item.reviewed", "knowledge_item", item.id,
                               detail={"decision": payload.decision, "comment": payload.comment})
    await db.commit()
    return ok({"id": item.id, "review_status": item.review_status,
               "index_status": item.index_status}, message="审核状态已更新")


@router.post("/items/index")
async def index_items(source_id: Optional[str] = None,
                      principal: dict = Depends(require_permission("ai.knowledge.sync")),
                      db: AsyncSession = Depends(get_db)):
    result = await knowledge_connector_service.index_approved_items(
        db, principal["organization_id"], source_id)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.items.indexed", "knowledge_item", source_id or "all",
                               detail=result)
    await db.commit()
    return ok(result, message="已审核情报条目已写入向量库；维度不一致会显式失败")


@router.get("/sources/health/overview")
async def source_health(principal: dict = Depends(require_permission("ai.knowledge.read")),
                        db: AsyncSession = Depends(get_db)):
    return ok(await knowledge_connector_service.health(db, principal["organization_id"]))


@router.get("/search/intel")
async def search_intel(q: str = Query(min_length=2), top_k: int = Query(default=10, ge=1, le=50),
                       principal: dict = Depends(require_permission("ai.knowledge.read")),
                       db: AsyncSession = Depends(get_db)):
    result = await rag_service.retrieve(db, principal["organization_id"], q, top_k=top_k)
    return ok(result)


@router.post("/evaluation/seed", status_code=201)
async def seed_eval_cases(principal: dict = Depends(require_permission("ai.knowledge.evaluate")),
                          db: AsyncSession = Depends(get_db)):
    created = await rag_eval_service.ensure_seed_cases(db, principal["organization_id"])
    await db.commit()
    return ok({"created": created, "note": "合成基线；上线前必须由安全分析师复核并冻结版本"})


@router.get("/evaluation/cases")
async def eval_cases(limit: int = Query(default=200, ge=1, le=500),
                     principal: dict = Depends(require_permission("ai.knowledge.evaluate")),
                     db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(RagEvalCase).where(RagEvalCase.organization_id == principal["organization_id"])
        .order_by(RagEvalCase.case_key).limit(limit)
    )).scalars().all()
    return ok({"total": len(rows), "items": [{
        "id": r.id, "case_key": r.case_key, "category": r.category, "question": r.question,
        "expected_source": r.expected_source, "expected_terms": r.expected_terms,
        "must_cite": r.must_cite, "max_age_days": r.max_age_days, "notes": r.notes,
    } for r in rows]})


@router.post("/evaluation/run")
async def run_eval(payload: EvalRunRequest,
                   principal: dict = Depends(require_permission("ai.knowledge.evaluate")),
                   db: AsyncSession = Depends(get_db)):
    run = await rag_eval_service.run_evaluation(
        db, principal["organization_id"], payload.limit, payload.case_keys)
    verdict = rag_eval_service.evaluate_thresholds(run)
    await audit_service.record(db, principal["organization_id"], principal["user_id"],
                               "knowledge.evaluation.run", "rag_eval_run", run.id,
                               detail={"passed": verdict.get("passed"),
                                       "recall": run.recall_at_k,
                                       "citation": run.citation_accuracy})
    await db.commit()
    return ok({"run_id": run.id, "status": run.status, "total": run.total,
               "passed_cases": run.passed, "recall_at_k": run.recall_at_k,
               "citation_accuracy": run.citation_accuracy,
               "stale_recognition": run.stale_recognition,
               "tenant_leak": run.tenant_leak,
               "unsupported_answers": run.unsupported_answers,
               "degraded_runs": run.degraded_runs,
               "gate": verdict, "details": run.details[:200]})


@router.get("/evaluation/runs")
async def eval_runs(principal: dict = Depends(require_permission("ai.knowledge.evaluate")),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(RagEvalRun).where(RagEvalRun.organization_id == principal["organization_id"])
        .order_by(RagEvalRun.started_at.desc()).limit(20)
    )).scalars().all()
    return ok([{"run_id": r.id, "status": r.status, "total": r.total, "passed": r.passed,
                "recall_at_k": r.recall_at_k, "citation_accuracy": r.citation_accuracy,
                "stale_recognition": r.stale_recognition, "tenant_leak": r.tenant_leak,
                "unsupported_answers": r.unsupported_answers,
                "degraded_runs": r.degraded_runs, "started_at": r.started_at,
                "finished_at": r.finished_at} for r in rows])
