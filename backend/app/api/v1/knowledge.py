"""知识库 API：仓库同步、文档审核门禁、源码线索检索、候选经验。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found, validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.ai import (
    AgentExperience,
    KnowledgeCandidate,
    KnowledgeDocument,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeRepository,
    SourceCodeChunk,
)
from app.models.system import AsyncJob
from app.services import knowledge_sync_service, rag_service, source_extractor, vector_store

router = APIRouter(prefix="/knowledge", tags=["知识库"])


class RepositoryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    repository_url: str = Field(min_length=3, max_length=500)
    branch: str = "main"
    enabled: bool = True
    sync_mode: str = Field(default="incremental", pattern="^(incremental|full)$")
    file_include: str = ""
    file_exclude: str = ""
    max_depth: int = Field(default=8, ge=1, le=20)
    auto_sync: bool = False
    sync_interval_hours: int = Field(default=24, ge=1, le=720)
    credential_ref: str = ""


class RepositoryUpdate(BaseModel):
    name: Optional[str] = None
    branch: Optional[str] = None
    enabled: Optional[bool] = None
    sync_mode: Optional[str] = Field(default=None, pattern="^(incremental|full)$")
    file_include: Optional[str] = None
    file_exclude: Optional[str] = None
    max_depth: Optional[int] = Field(default=None, ge=1, le=20)
    auto_sync: Optional[bool] = None
    sync_interval_hours: Optional[int] = Field(default=None, ge=1, le=720)
    credential_ref: Optional[str] = None


class ReviewRequest(BaseModel):
    action: str = Field(pattern="^(approve|reject|withdraw)$")
    comment: str = ""


class SyncRequest(BaseModel):
    repository_id: Optional[str] = None
    repository_url: Optional[str] = None
    branch: str = "main"
    force: bool = False


def _repo_dict(r: KnowledgeRepository) -> dict:
    return {"repository_id": r.id, "name": r.name, "repository_url": r.repository_url,
            "branch": r.branch, "enabled": r.enabled, "sync_status": r.sync_status,
            "last_sync_at": r.last_sync_at, "last_commit_sha": r.last_commit_sha,
            "sync_mode": r.sync_mode, "file_include": r.file_include,
            "file_exclude": r.file_exclude, "max_depth": r.max_depth,
            "auto_sync": r.auto_sync, "sync_interval_hours": r.sync_interval_hours,
            "credential_ref": r.credential_ref}


@router.get("/repositories")
async def list_repositories(principal: dict = Depends(require_permission("ai.knowledge.read")),
                            db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(KnowledgeRepository).where(KnowledgeRepository.organization_id == principal["organization_id"])
        .order_by(KnowledgeRepository.created_at.desc())
    )).scalars().all()
    return ok([_repo_dict(r) for r in rows])


@router.get("/github/repos")
async def list_github_repositories(principal: dict = Depends(require_permission("ai.knowledge.read")),
                                   db: AsyncSession = Depends(get_db)):
    return await list_repositories(principal, db)


@router.post("/repositories", status_code=201)
async def create_repository(payload: RepositoryCreate,
                            principal: dict = Depends(require_permission("ai.knowledge.sync")),
                            db: AsyncSession = Depends(get_db)):
    url = payload.repository_url
    is_local = url.startswith("/") or url.startswith("file") or (
        len(url) > 2 and url[1] == ":" and url[2] in ("\\", "/"))
    if not (url.startswith("http") or is_local):
        raise validation_error("仓库地址必须是 GitHub URL 或本地镜像路径")
    repo = KnowledgeRepository(
        organization_id=principal["organization_id"], name=payload.name,
        repository_url=payload.repository_url, branch=payload.branch,
        enabled=payload.enabled, sync_status="idle",
        sync_mode=payload.sync_mode, file_include=payload.file_include,
        file_exclude=payload.file_exclude, max_depth=payload.max_depth,
        auto_sync=payload.auto_sync, sync_interval_hours=payload.sync_interval_hours,
        credential_ref=payload.credential_ref.strip(),
        created_by=principal["user_id"],
    )
    db.add(repo)
    await db.commit()
    await db.refresh(repo)
    return ok(_repo_dict(repo), code="CREATED")


@router.put("/repositories/{repository_id}")
async def update_repository(repository_id: str, payload: RepositoryUpdate,
                            principal: dict = Depends(require_permission("ai.knowledge.sync")),
                            db: AsyncSession = Depends(get_db)):
    repo = (await db.execute(
        select(KnowledgeRepository).where(KnowledgeRepository.id == repository_id,
                                          KnowledgeRepository.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if repo is None:
        raise not_found("知识仓库")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(repo, field, value)
    await db.commit()
    await db.refresh(repo)
    return ok(_repo_dict(repo), message="仓库配置已更新，下次同步生效")


@router.get("/repositories/{repository_id}/jobs")
async def repository_jobs(repository_id: str, limit: int = Query(default=20, ge=1, le=100),
                          principal: dict = Depends(require_permission("ai.knowledge.read")),
                          db: AsyncSession = Depends(get_db)):
    """同步任务日志：状态、进度、结果与失败原因（本地存储，不外发）。"""
    jobs = (await db.execute(
        select(AsyncJob).where(AsyncJob.organization_id == principal["organization_id"],
                               AsyncJob.job_type == "knowledge_sync")
        .order_by(AsyncJob.created_at.desc()).limit(limit)
    )).scalars().all()
    result = []
    for job in jobs:
        payload = job.payload or {}
        if payload.get("repository_id") != repository_id:
            continue
        result.append({"job_id": job.id, "status": job.status, "progress": job.progress,
                       "message": job.message, "result": job.result,
                       "created_at": job.created_at, "updated_at": job.updated_at})
    return ok(result)


async def _run_sync_job(org_id: str, repo_id: str, job_id: str, force: bool):
    try:
        await knowledge_sync_service.run_sync(org_id, repo_id, job_id, force)
    except Exception:  # noqa: BLE001
        # 失败状态已由服务写入 AsyncJob，不向外抛出后台异常
        pass


@router.post("/repositories/{repository_id}/sync", status_code=202)
async def sync_repository(repository_id: str, background: BackgroundTasks,
                          force: bool = Query(default=False),
                          principal: dict = Depends(require_permission("ai.knowledge.sync")),
                          db: AsyncSession = Depends(get_db)):
    repo = (await db.execute(
        select(KnowledgeRepository).where(KnowledgeRepository.id == repository_id,
                                          KnowledgeRepository.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if repo is None:
        raise not_found("知识仓库")
    job = AsyncJob(organization_id=principal["organization_id"], job_type="knowledge_sync",
                   status="queued", progress=0, message="等待同步",
                   payload={"repository_id": repo.id, "force": force},
                   created_by=principal["user_id"], created_at=datetime.now(timezone.utc))
    db.add(job)
    await db.commit()
    await db.refresh(job)
    background.add_task(_run_sync_job, principal["organization_id"], repo.id, job.id, force)
    return ok({"job_id": job.id, "status": job.status}, code="ACCEPTED", message="同步任务已排队")


@router.post("/github/sync", status_code=202)
async def sync_github(payload: SyncRequest, background: BackgroundTasks,
                      principal: dict = Depends(require_permission("ai.knowledge.sync")),
                      db: AsyncSession = Depends(get_db)):
    repo = None
    if payload.repository_id:
        repo = (await db.execute(
            select(KnowledgeRepository).where(
                KnowledgeRepository.id == payload.repository_id,
                KnowledgeRepository.organization_id == principal["organization_id"])
        )).scalar_one_or_none()
    if repo is None and payload.repository_url:
        repo = KnowledgeRepository(
            organization_id=principal["organization_id"], name=payload.repository_url.split("/")[-1][:200],
            repository_url=payload.repository_url, branch=payload.branch, enabled=True,
            sync_status="idle", created_by=principal["user_id"],
        )
        db.add(repo)
        await db.flush()
    if repo is None:
        raise not_found("知识仓库")
    job = AsyncJob(organization_id=principal["organization_id"], job_type="knowledge_sync",
                   status="queued", progress=0, message="等待同步",
                   payload={"repository_id": repo.id, "force": payload.force},
                   created_by=principal["user_id"], created_at=datetime.now(timezone.utc))
    db.add(job)
    await db.commit()
    await db.refresh(job)
    background.add_task(_run_sync_job, principal["organization_id"], repo.id, job.id, payload.force)
    return ok({"job_id": job.id, "repository_id": repo.id}, code="ACCEPTED", message="同步任务已排队")


@router.get("/jobs/{job_id}")
async def get_job(job_id: str, principal: dict = Depends(require_permission("ai.knowledge.read")),
                  db: AsyncSession = Depends(get_db)):
    job = (await db.execute(
        select(AsyncJob).where(AsyncJob.id == job_id,
                               AsyncJob.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if job is None:
        raise not_found("任务")
    return ok({"job_id": job.id, "status": job.status, "progress": job.progress,
               "message": job.message, "result": job.result, "updated_at": job.updated_at})


@router.get("/documents")
async def list_documents(status: Optional[str] = None,
                         repository_id: Optional[str] = None,
                         principal: dict = Depends(require_permission("ai.knowledge.read")),
                         db: AsyncSession = Depends(get_db)):
    stmt = select(KnowledgeDocument).where(KnowledgeDocument.organization_id == principal["organization_id"])
    if status:
        stmt = stmt.where(KnowledgeDocument.review_status == status)
    if repository_id:
        stmt = stmt.where(KnowledgeDocument.repository_id == repository_id)
    rows = (await db.execute(stmt.order_by(KnowledgeDocument.created_at.desc()).limit(500))).scalars().all()
    return ok([{"document_id": d.id, "file_path": d.file_path, "language": d.language,
                "review_status": d.review_status, "version": d.version,
                "size_bytes": d.size_bytes, "summary": d.summary,
                "extraction_mode": d.extraction_mode, "commit_sha": d.commit_sha,
                "repository_id": d.repository_id} for d in rows])


@router.get("/documents/{document_id}")
async def get_document(document_id: str,
                       principal: dict = Depends(require_permission("ai.knowledge.read")),
                       db: AsyncSession = Depends(get_db)):
    doc = (await db.execute(
        select(KnowledgeDocument).where(KnowledgeDocument.id == document_id,
                                        KnowledgeDocument.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if doc is None:
        raise not_found("知识文档")
    chunks = (await db.execute(
        select(SourceCodeChunk).where(SourceCodeChunk.document_id == doc.id)
        .order_by(SourceCodeChunk.start_line).limit(50)
    )).scalars().all()
    entities = (await db.execute(
        select(KnowledgeEntity).where(KnowledgeEntity.document_id == doc.id).limit(200)
    )).scalars().all()
    return ok({
        "document_id": doc.id, "file_path": doc.file_path, "language": doc.language,
        "review_status": doc.review_status, "version": doc.version, "summary": doc.summary,
        "extraction_mode": doc.extraction_mode,
        "chunks": [{"chunk_id": c.id, "start_line": c.start_line, "end_line": c.end_line,
                    "snippet": c.snippet[:4000]} for c in chunks],
        "entities": [{"name": e.name, "entity_type": e.entity_type,
                      "attributes": e.attributes, "chunk_id": e.chunk_id} for e in entities],
    })


@router.post("/documents/{document_id}/review")
async def review_document(document_id: str, payload: ReviewRequest,
                          principal: dict = Depends(require_permission("ai.knowledge.review")),
                          db: AsyncSession = Depends(get_db)):
    doc = (await db.execute(
        select(KnowledgeDocument).where(KnowledgeDocument.id == document_id,
                                        KnowledgeDocument.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if doc is None:
        raise not_found("知识文档")

    if payload.action == "approve":
        doc.review_status = "approved"
        await db.commit()
        chunks = (await db.execute(
            select(SourceCodeChunk).where(SourceCodeChunk.document_id == doc.id)
        )).scalars().all()
        index_result = await rag_service.index_document(db, principal["organization_id"], doc, chunks)
        return ok({"document_id": doc.id, "review_status": doc.review_status, "index": index_result},
                  message="审核通过并已写入检索索引")
    if payload.action == "withdraw":
        doc.review_status = "withdrawn"
        await db.commit()
        await vector_store.delete_document(principal["organization_id"], doc.id)
        return ok({"document_id": doc.id, "review_status": doc.review_status}, message="已撤回")
    doc.review_status = "rejected"
    await db.commit()
    await vector_store.delete_document(principal["organization_id"], doc.id)
    return ok({"document_id": doc.id, "review_status": doc.review_status}, message="已驳回")


@router.post("/review")
async def review_alias(payload: dict,
                       principal: dict = Depends(require_permission("ai.knowledge.review")),
                       db: AsyncSession = Depends(get_db)):
    document_id = payload.get("document_id") or payload.get("id")
    if not document_id:
        raise validation_error("缺少 document_id")
    return await review_document(document_id, ReviewRequest(
        action=payload.get("action", "approve"), comment=payload.get("comment", "")), principal, db)


@router.get("/search/source")
async def search_source(q: str = Query(min_length=1, max_length=500),
                        top_k: int = Query(default=12, ge=1, le=50),
                        principal: dict = Depends(require_permission("ai.source.search")),
                        db: AsyncSession = Depends(get_db)):
    result = await rag_service.retrieve(db, principal["organization_id"], q, top_k=top_k)
    return ok(result, message="结果仅含已审核知识；低置信线索需人工确认")


@router.post("/source-search")
async def source_search_alias(payload: dict,
                              principal: dict = Depends(require_permission("ai.source.search")),
                              db: AsyncSession = Depends(get_db)):
    """兼容检索台契约：返回 results + 抽取 Prompt 说明，不返回任何攻击载荷。"""
    query = payload.get("query", "")
    top_k = min(int(payload.get("top_k", 12)), 50)
    result = await rag_service.retrieve(db, principal["organization_id"], query, top_k=top_k)
    results = []
    for ref in result["references"]:
        results.append({
            "document_id": ref.get("document_id"), "file_path": ref.get("file_path"),
            "snippet": ref.get("snippet", ""), "confidence": ref.get("confidence"),
            "source_type": ref.get("source_type"), "matched_by": ref.get("matched_by"),
            "advisory_only": ref.get("advisory_only"),
        })
    return ok({"query": query, "results": results, "degraded": result.get("degraded"),
               "embedding_provider": result.get("embedding_provider"),
               "stats": result.get("stats"), "extraction_prompt": source_extractor.EXTRACTION_PROMPT,
               "boundary": "仅检索已审核知识；低置信线索仅作参考，不自动生成验证任务。"})


@router.get("/candidates")
async def list_candidates(principal: dict = Depends(require_permission("ai.knowledge.read")),
                          db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(KnowledgeCandidate).where(KnowledgeCandidate.organization_id == principal["organization_id"])
        .order_by(KnowledgeCandidate.created_at.desc()).limit(200)
    )).scalars().all()
    return ok([{"candidate_id": c.id, "title": c.title, "content": c.content,
                "status": c.status, "source_document_id": c.source_document_id,
                "created_at": c.created_at} for c in rows])


@router.get("/review")
async def review_queue(principal: dict = Depends(require_permission("ai.knowledge.review")),
                       db: AsyncSession = Depends(get_db)):
    docs = (await db.execute(
        select(KnowledgeDocument).where(
            KnowledgeDocument.organization_id == principal["organization_id"],
            KnowledgeDocument.review_status == "pending")
        .order_by(KnowledgeDocument.created_at.desc()).limit(200)
    )).scalars().all()
    candidates = (await db.execute(
        select(KnowledgeCandidate).where(
            KnowledgeCandidate.organization_id == principal["organization_id"],
            KnowledgeCandidate.status == "pending").limit(200)
    )).scalars().all()
    return ok({"documents": [{"document_id": d.id, "file_path": d.file_path,
                              "summary": d.summary, "extraction_mode": d.extraction_mode}
                             for d in docs],
               "candidates": [{"candidate_id": c.id, "title": c.title, "content": c.content}
                              for c in candidates]})


@router.post("/candidates/{candidate_id}/review")
async def review_candidate(candidate_id: str, payload: ReviewRequest,
                           principal: dict = Depends(require_permission("ai.knowledge.review")),
                           db: AsyncSession = Depends(get_db)):
    candidate = (await db.execute(
        select(KnowledgeCandidate).where(KnowledgeCandidate.id == candidate_id,
                                         KnowledgeCandidate.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if candidate is None:
        raise not_found("候选知识")
    if payload.action == "approve":
        candidate.status = "approved"
        db.add(AgentExperience(
            organization_id=principal["organization_id"], title=candidate.title,
            content=candidate.content, review_status="approved",
            source_plan_id=None, created_by=principal["user_id"],
        ))
    else:
        candidate.status = "rejected"
    await db.commit()
    return ok({"candidate_id": candidate.id, "status": candidate.status},
              message="候选经验已审核")


@router.get("/stats")
async def stats(principal: dict = Depends(require_permission("ai.knowledge.read")),
                db: AsyncSession = Depends(get_db)):
    org_id = principal["organization_id"]
    docs = await db.scalar(select(func.count()).select_from(KnowledgeDocument)
                           .where(KnowledgeDocument.organization_id == org_id))
    approved = await db.scalar(select(func.count()).select_from(KnowledgeDocument)
                               .where(KnowledgeDocument.organization_id == org_id,
                                      KnowledgeDocument.review_status == "approved"))
    chunks = await db.scalar(select(func.count()).select_from(SourceCodeChunk)
                             .where(SourceCodeChunk.organization_id == org_id))
    entities = await db.scalar(select(func.count()).select_from(KnowledgeEntity)
                               .where(KnowledgeEntity.organization_id == org_id))
    relations = await db.scalar(select(func.count()).select_from(KnowledgeRelation)
                                .where(KnowledgeRelation.organization_id == org_id))
    return ok({"documents": docs or 0, "approved": approved or 0, "chunks": chunks or 0,
               "entities": entities or 0, "relations": relations or 0,
               "vector": vector_store.stats(org_id)})
