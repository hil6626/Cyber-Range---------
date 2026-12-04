"""混合检索（Graph + Vector + History）与重排序。

流程对齐交付规范：
1) 结构化检索：按依赖包名/版本、框架、路径实体命中已审核知识；
2) 向量语义召回：top_k、相似度阈值过滤；
3) 重排序：source 权重（GitHub 源码 0.5 / CVE 0.3 / 历史经验 0.2）可配置；
4) 置信度门禁：<0.4 仅作参考，禁止自动生成验证任务。
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.ai import (
    AgentExperience,
    KnowledgeDocument,
    KnowledgeEntity,
    SourceCodeChunk,
)
from app.models.extended import KnowledgeItem, KnowledgeSource
from app.models.red import Asset, AssetDependency, AssetService
from app.services import embedding_service, vector_store

DEFAULT_WEIGHTS = {"github_src": 0.5, "cve": 0.3, "history_case": 0.2}


def _tokens(text: str) -> List[str]:
    return [t for t in re.split(r"[^A-Za-z0-9_.\-]+", (text or "").lower()) if len(t) >= 2]


async def retrieve(
    db: AsyncSession,
    organization_id: str,
    query: str,
    top_k: int = 12,
    weights: Optional[Dict[str, float]] = None,
    similarity_threshold: float = 0.15,
    dependency_names: Optional[List[str]] = None,
) -> dict:
    weights = {**DEFAULT_WEIGHTS, **(weights or {})}
    tokens = _tokens(query)[:16]
    dependency_names = [d.lower() for d in (dependency_names or [])]

    docs_result = await db.execute(
        select(KnowledgeDocument).where(
            KnowledgeDocument.organization_id == organization_id,
            KnowledgeDocument.review_status == "approved",
        )
    )
    docs = {d.id: d for d in docs_result.scalars().all()}
    items_result = await db.execute(
        select(KnowledgeItem).where(
            KnowledgeItem.organization_id == organization_id,
            KnowledgeItem.review_status == "approved",
        )
    )
    items = {i.id: i for i in items_result.scalars().all()}
    source_rows = (await db.execute(
        select(KnowledgeSource).where(KnowledgeSource.organization_id == organization_id)
    )).scalars().all()
    source_keys = {s.id: s.source_key for s in source_rows}
    if not docs and not items:
        return {"references": [], "embedding_provider": None, "degraded": False,
                "stats": {"structured": 0, "vector": 0, "history": 0}, "threshold": settings.manual_review_confidence}

    # ---------- 1. 结构化检索 ----------
    structured: Dict[str, dict] = {}
    if tokens or dependency_names:
        conditions = []
        for token in tokens:
            conditions.append(KnowledgeDocument.file_path.ilike(f"%{token}%"))
        if conditions:
            matched_docs = (await db.execute(
                select(KnowledgeDocument).where(
                    KnowledgeDocument.id.in_(list(docs.keys())),
                    or_(*conditions),
                )
            )).scalars().all()
            for doc in matched_docs:
                structured[doc.id] = {"score": 0.55, "matched_by": "path"}

        entity_conditions = [KnowledgeEntity.name.ilike(f"%{t}%") for t in (tokens + dependency_names)]
        if entity_conditions:
            entities = (await db.execute(
                select(KnowledgeEntity).where(
                    KnowledgeEntity.organization_id == organization_id,
                    KnowledgeEntity.document_id.in_(list(docs.keys())),
                    or_(*entity_conditions),
                )
            )).scalars().all()
            for entity in entities:
                exact = entity.name.lower() in dependency_names
                current = structured.get(entity.document_id)
                score = 0.85 if exact else 0.7
                if current is None or current["score"] < score:
                    structured[entity.document_id] = {
                        "score": score,
                        "matched_by": f"entity:{entity.entity_type}",
                        "entity": entity.name,
                        "chunk_id": entity.chunk_id,
                    }

        # 多源情报条目：按 CVE / CWE / 软件名 / 标题做结构化命中
        item_conditions = []
        for token in (tokens + dependency_names):
            item_conditions.extend([
                KnowledgeItem.external_id.ilike(f"%{token}%"),
                KnowledgeItem.title.ilike(f"%{token}%"),
                KnowledgeItem.summary.ilike(f"%{token}%"),
            ])
        if item_conditions:
            matched_items = (await db.execute(
                select(KnowledgeItem).where(
                    KnowledgeItem.id.in_(list(items.keys())),
                    or_(*item_conditions),
                )
            )).scalars().all()
            for item in matched_items:
                exact = any(item.external_id.lower() == t.lower() for t in (tokens + dependency_names))
                structured[item.id] = {"score": 0.9 if exact else 0.65,
                                       "matched_by": f"intel:{item.item_type}"}

    # ---------- 2. 向量召回 ----------
    vector_hits: List[dict] = []
    provider = None
    degraded = False
    if query.strip():
        vector, provider, degraded = await embedding_service.embed_query(query)
        hits = await vector_store.search(organization_id, vector, top_k=top_k,
                                         filters={"organization_id": organization_id})
        for hit in hits:
            payload = hit.get("payload", {})
            target_id = payload.get("document_id") or payload.get("item_id")
            if target_id not in docs and target_id not in items:
                continue
            if hit["score"] < similarity_threshold:
                continue
            vector_hits.append({"document_id": target_id,
                                "chunk_id": payload.get("chunk_id"),
                                "score": max(0.0, min(1.0, float(hit["score"]))),
                                "snippet": payload.get("text", "")[:1200],
                                "matched_by": "vector"})

    # ---------- 3. 合并 + 重排序 ----------
    merged: Dict[str, dict] = {}
    for doc_id, info in structured.items():
        merged[doc_id] = {"document_id": doc_id, "structured_score": info["score"],
                          "vector_score": 0.0, "matched_by": info["matched_by"],
                          "snippet": "", "chunk_id": info.get("chunk_id")}
    for hit in vector_hits:
        entry = merged.setdefault(hit["document_id"], {
            "document_id": hit["document_id"], "structured_score": 0.0,
            "vector_score": 0.0, "matched_by": "vector", "snippet": "", "chunk_id": None,
        })
        entry["vector_score"] = max(entry["vector_score"], hit["score"])
        if hit["snippet"]:
            entry["snippet"] = hit["snippet"]
            entry["chunk_id"] = hit["chunk_id"]

    references: List[dict] = []
    for doc_id, entry in merged.items():
        if doc_id in docs:
            doc = docs[doc_id]
            weight = max(0.0, float(weights.get("github_src", 0.5)))
            # 置信度 = 结构化命中 + 向量相似 + 来源权重；权重项上限 0.1，避免低权重直接压死
            base = (0.55 * entry["structured_score"] + 0.35 * entry["vector_score"]
                    + 0.10 * min(1.0, weight / 0.5))
            confidence = round(min(0.99, base), 3)
            if not entry["snippet"]:
                chunk = (await db.execute(
                    select(SourceCodeChunk).where(SourceCodeChunk.document_id == doc_id).limit(1)
                )).scalar_one_or_none()
                entry["snippet"] = (chunk.snippet[:1200] if chunk else "")
                entry["chunk_id"] = chunk.id if chunk else None
            references.append({
                "knowledge_id": doc_id,
                "document_id": doc_id,
                "source_type": "github_src",
                "file_path": doc.file_path,
                "confidence": confidence,
                "matched_by": entry["matched_by"],
                "chunk_id": entry["chunk_id"],
                "snippet": entry["snippet"],
                "review_status": doc.review_status,
                "advisory_only": confidence < settings.manual_review_confidence,
            })
            continue
        item = items.get(doc_id)
        if item is None:
            continue
        source_key = source_keys.get(item.source_id, "intel")
        weight = max(0.0, float(weights.get(source_key, weights.get("cve", 0.3))))
        base = (0.55 * entry["structured_score"] + 0.35 * entry["vector_score"]
                + 0.10 * min(1.0, weight / 0.5))
        confidence = round(min(0.99, base), 3)
        references.append({
            "knowledge_id": item.id,
            "document_id": None,
            "item_id": item.id,
            "source_type": source_key,
            "source_name": item.item_type,
            "external_id": item.external_id,
            "file_path": item.title,
            "url": item.url,
            "cve_ids": item.cve_ids,
            "cwe_ids": item.cwe_ids,
            "confidence": confidence,
            "matched_by": entry["matched_by"],
            "snippet": entry["snippet"] or item.summary[:1200],
            "review_status": item.review_status,
            "published_at": item.published_at,
            "advisory_only": confidence < settings.manual_review_confidence,
        })

    # ---------- 4. 历史经验（仅已批准） ----------
    history_count = 0
    experiences = (await db.execute(
        select(AgentExperience).where(
            AgentExperience.organization_id == organization_id,
            AgentExperience.review_status == "approved",
        ).limit(20)
    )).scalars().all()
    for exp in experiences:
        haystack = f"{exp.title} {exp.content}".lower()
        if tokens and not any(t in haystack for t in tokens):
            continue
        history_count += 1
        references.append({
            "knowledge_id": exp.id,
            "document_id": None,
            "source_type": "history_case",
            "file_path": exp.title,
            "confidence": 0.6,
            "matched_by": "history",
            "snippet": exp.content[:800],
            "review_status": "approved",
            "advisory_only": False,
        })

    references.sort(key=lambda r: r["confidence"], reverse=True)
    references = references[:top_k]
    return {
        "references": references,
        "embedding_provider": provider,
        "degraded": degraded,
        "threshold": settings.manual_review_confidence,
        "stats": {"structured": len(structured), "vector": len(vector_hits),
                  "history": history_count, "returned": len(references)},
    }


async def build_asset_query(db: AsyncSession, asset: Asset) -> tuple[str, List[str]]:
    services = (await db.execute(select(AssetService).where(AssetService.asset_id == asset.id))).scalars().all()
    deps = (await db.execute(select(AssetDependency).where(AssetDependency.asset_id == asset.id))).scalars().all()
    parts = [asset.name, asset.hostname, asset.ip_address, asset.asset_type, asset.description]
    deps_names: List[str] = []
    for svc in services:
        parts += [svc.service_name, svc.version, str(svc.port), svc.protocol]
        if svc.service_name:
            deps_names.append(svc.service_name)
    for dep in deps:
        parts.append(dep.relation_type)
    return " ".join(p for p in parts if p), deps_names


async def index_document(db: AsyncSession, organization_id: str, document: KnowledgeDocument,
                         chunks: List[SourceCodeChunk]) -> dict:
    """把已审核文档切片写入向量库；调用方必须确保审核门禁已通过。"""
    if not chunks:
        return {"indexed": 0, "backend": "none"}
    texts = [c.snippet for c in chunks]
    vectors, provider, degraded = await embedding_service.embed_texts(texts)
    points = []
    for chunk, vector in zip(chunks, vectors):
        points.append({
            "id": chunk.id,
            "vector": vector,
            "payload": {
                "organization_id": organization_id,
                "document_id": document.id,
                "chunk_id": chunk.id,
                "file_path": document.file_path,
                "text": chunk.snippet[:2000],
                "review_status": document.review_status,
            },
        })
    backend = await vector_store.upsert(organization_id, points, len(vectors[0]))
    return {"indexed": len(points), "backend": backend, "provider": provider, "degraded": degraded}
