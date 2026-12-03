"""知识服务：仓库配置、文档与审核门禁；未审核内容不进入正式检索范围。"""
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, policy_denied
from app.models.ai import (
    KnowledgeDocument,
    KnowledgeEntity,
    KnowledgeRelation,
    KnowledgeRepository,
    KnowledgeReview,
    SourceCodeChunk,
)

# 源码实体抽取 Prompt 框架（模型网关可用时按此模板调用；当前默认本地降级，不发起外部 LLM 调用）
SOURCE_EXTRACTION_PROMPT = {
    "role": "安全源码语义抽取专家",
    "rules": [
        "仅从代码片段提取安全攻防实体，禁止编造不存在的内容",
        "识别路由/参数/过滤/鉴权/命令拼接/上传/反序列化/SSRF/模板渲染/SQL 拼接等入口",
        "识别依赖包名、版本约束、受影响版本区间与修复版本",
        "关联 CVE、触发条件、可利用参数、绕过逻辑与验证思路",
        "输出 JSON；无安全相关内容时实体列表为空并降低置信度",
    ],
    "output_schema": {
        "snippet_hash": "str",
        "repo_url": "str",
        "file_path": "str",
        "service_framework": "str",
        "dependency_list": [{"pkg_name": "", "version_constraint": "", "affected_range": ""}],
        "security_entry_points": [{"entry_type": "", "param_name": "", "trigger_condition": ""}],
        "cve_refs": [],
        "payload_hints": [],
        "bypass_logic": [],
        "verify_idea": "",
        "scene_tags": [],
        "confidence": 0.0,
    },
}


async def list_repositories(db: AsyncSession, organization_id: str):
    result = await db.execute(
        select(KnowledgeRepository).where(KnowledgeRepository.organization_id == organization_id)
    )
    return result.scalars().all()


async def create_repository(db: AsyncSession, principal: dict, payload: dict) -> KnowledgeRepository:
    repo = KnowledgeRepository(
        organization_id=principal["organization_id"],
        name=payload.get("name", ""),
        provider=payload.get("provider", "github"),
        repository_url=payload.get("repository_url", ""),
        branch=payload.get("branch", "main"),
        credential_ref=payload.get("credential_ref", ""),
        sync_mode=payload.get("sync_mode", "incremental"),
        enabled=payload.get("enabled", True),
    )
    db.add(repo)
    await db.commit()
    await db.refresh(repo)
    return repo


async def search_approved(db: AsyncSession, organization_id: str, query: str, top_k: int = 10):
    """语义检索的服务端门禁：仅返回已审核且未撤回的文档；向量检索由 Qdrant 适配器补充。"""
    stmt = select(KnowledgeDocument).where(
        KnowledgeDocument.organization_id == organization_id,
        KnowledgeDocument.review_status == "approved",
    )
    if query:
        stmt = stmt.where(KnowledgeDocument.file_path.ilike(f"%{query}%"))
    result = await db.execute(stmt.limit(top_k))
    return result.scalars().all()


async def search_structured(db: AsyncSession, organization_id: str, query: str, top_k: int = 10):
    """结构化源码检索：返回已审核文档的片段、实体与关系；向量语义召回由 Qdrant 适配器补充。"""
    stmt = select(KnowledgeDocument).where(
        KnowledgeDocument.organization_id == organization_id,
        KnowledgeDocument.review_status == "approved",
    )
    if query:
        stmt = stmt.where(KnowledgeDocument.file_path.ilike(f"%{query}%"))
    docs = (await db.execute(stmt.limit(top_k))).scalars().all()

    results: list[dict] = []
    for doc in docs:
        chunks = (await db.execute(
            select(SourceCodeChunk).where(SourceCodeChunk.document_id == doc.id)
        )).scalars().all()
        entities = (await db.execute(
            select(KnowledgeEntity).where(KnowledgeEntity.document_id == doc.id)
        )).scalars().all()
        entity_ids = [e.id for e in entities]
        relations: list[dict] = []
        if entity_ids:
            rel_rows = (await db.execute(
                select(KnowledgeRelation).where(KnowledgeRelation.source_entity_id.in_(entity_ids))
            )).scalars().all()
            relations = [{"source": r.source_entity_id, "target": r.target_entity_id,
                          "relation": r.relation_type} for r in rel_rows]
        results.append({
            "document_id": doc.id,
            "file_path": doc.file_path,
            "language": doc.language,
            "snippets": [{"start_line": c.start_line, "end_line": c.end_line, "snippet": c.snippet}
                         for c in chunks],
            "entities": [{"id": e.id, "name": e.name, "entity_type": e.entity_type} for e in entities],
            "relations": relations,
        })
    return results


async def review_document(db: AsyncSession, principal: dict, document_id: str, decision: str, comment: str) -> KnowledgeDocument:
    result = await db.execute(
        select(KnowledgeDocument).where(
            KnowledgeDocument.id == document_id,
            KnowledgeDocument.organization_id == principal["organization_id"],
        )
    )
    doc = result.scalar_one_or_none()
    if doc is None:
        raise not_found("知识文档")
    if decision not in ("approved", "rejected", "request_changes"):
        raise policy_denied("审核决策无效")
    doc.review_status = {"approved": "approved", "rejected": "rejected",
                         "request_changes": "pending"}[decision]
    db.add(KnowledgeReview(
        document_id=doc.id, reviewer_id=principal["user_id"],
        decision=decision, comment=comment, organization_id=principal["organization_id"],
    ))
    await db.commit()
    await db.refresh(doc)
    return doc
