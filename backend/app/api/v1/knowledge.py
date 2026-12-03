"""知识中心 API：仓库、同步任务、检索、审核门禁。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.ai import KnowledgeDocument, KnowledgeRepository
from app.services import knowledge_service, report_service
from app.services.knowledge_service import SOURCE_EXTRACTION_PROMPT

router = APIRouter(prefix="/knowledge", tags=["知识中心"])


@router.get("/repositories")
async def list_repos(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    repos = await knowledge_service.list_repositories(db, principal["organization_id"])
    return ok([{
        "id": r.id, "name": r.name, "provider": r.provider, "repository_url": r.repository_url,
        "branch": r.branch, "sync_mode": r.sync_mode, "enabled": r.enabled,
        "last_commit_sha": r.last_commit_sha, "status": r.status,
    } for r in repos])


@router.post("/repositories", status_code=201)
async def create_repo(payload: dict,
                      principal: dict = Depends(require_permission("ai.knowledge.sync")),
                      db: AsyncSession = Depends(get_db)):
    repo = await knowledge_service.create_repository(db, principal, payload)
    return ok({"id": repo.id, "name": repo.name}, code="CREATED", message="知识源已登记")


@router.post("/repositories/{repo_id}/sync", status_code=202)
async def sync_repo(repo_id: str, principal: dict = Depends(require_permission("ai.knowledge.sync")),
                    db: AsyncSession = Depends(get_db)):
    # 脚手架：登记异步 Job；实际 GitHub 拉取/切片/向量化由知识 Worker 执行（当前 NOT RUN）
    job = await report_service.create_job(db, principal, {"report_type": "knowledge_sync", "repository_id": repo_id})
    return ok({"job_id": job.id, "status": job.status}, code="ACCEPTED", message="同步任务已排队，待 Worker 执行")


@router.post("/search")
async def search(payload: dict, principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    docs = await knowledge_service.search_approved(
        db, principal["organization_id"], payload.get("query", ""), payload.get("top_k", 10)
    )
    return ok({"results": [{
        "document_id": d.id, "file_path": d.file_path, "language": d.language,
        "review_status": d.review_status, "version": d.version,
    } for d in docs], "total": len(docs)})


@router.post("/source-search")
async def source_search(payload: dict, principal: dict = Depends(get_current_principal),
                        db: AsyncSession = Depends(get_db)):
    results = await knowledge_service.search_structured(
        db, principal["organization_id"], payload.get("query", ""), payload.get("top_k", 10)
    )
    return ok({"results": results, "extraction_prompt": SOURCE_EXTRACTION_PROMPT})


@router.get("/extraction-prompt")
async def extraction_prompt(principal: dict = Depends(get_current_principal)):
    return ok(SOURCE_EXTRACTION_PROMPT)


@router.get("/reviews")
async def pending_reviews(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(KnowledgeDocument).where(
            KnowledgeDocument.organization_id == principal["organization_id"],
            KnowledgeDocument.review_status == "pending",
        )
    )
    return ok([{"document_id": d.id, "file_path": d.file_path, "review_status": d.review_status}
               for d in result.scalars().all()])


@router.post("/documents/{document_id}/approve")
async def approve_document(document_id: str, principal: dict = Depends(require_permission("ai.knowledge.review")),
                           db: AsyncSession = Depends(get_db)):
    doc = await knowledge_service.review_document(db, principal, document_id, "approved", "已审核通过")
    return ok({"document_id": doc.id, "review_status": doc.review_status})


@router.post("/documents/{document_id}/reject")
async def reject_document(document_id: str, principal: dict = Depends(require_permission("ai.knowledge.review")),
                          db: AsyncSession = Depends(get_db)):
    doc = await knowledge_service.review_document(db, principal, document_id, "rejected", "审核拒绝")
    return ok({"document_id": doc.id, "review_status": doc.review_status})
