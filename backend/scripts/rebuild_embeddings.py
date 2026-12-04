"""重建知识向量索引：切换 embedding 维度/模型后运行，避免 256/768 维混用。

用法：
  python scripts/rebuild_embeddings.py --organization-id <uuid>
  python scripts/rebuild_embeddings.py --all

真实行为：读取已审核文档的代码切片，调用当前 embedding provider，重建 Qdrant
collection（维度不一致时）或清空本地索引；失败显式退出，不伪造成功。
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.database import AsyncSessionLocal  # noqa: E402
from app.models.ai import KnowledgeDocument, SourceCodeChunk  # noqa: E402
from app.services import embedding_service, vector_store  # noqa: E402


async def rebuild(organization_id: str | None, batch_size: int = 32) -> dict:
    async with AsyncSessionLocal() as db:
        query = select(KnowledgeDocument).where(KnowledgeDocument.review_status == "approved")
        if organization_id:
            query = query.where(KnowledgeDocument.organization_id == organization_id)
        docs = (await db.execute(query)).scalars().all()
        if not docs:
            return {"documents": 0, "chunks": 0, "provider": "", "degraded": True}
        chunks = (await db.execute(
            select(SourceCodeChunk).where(SourceCodeChunk.document_id.in_([d.id for d in docs]))
        )).scalars().all()
        if not chunks:
            return {"documents": len(docs), "chunks": 0, "provider": "", "degraded": True}

    # 先用首批确定真实维度；降级 local-hash 不具备语义能力，直接拒绝
    first_vectors, provider_name, degraded = await embedding_service.embed_texts(
        [c.snippet for c in chunks[:batch_size]])
    if degraded or not first_vectors:
        raise SystemExit("embedding provider 返回降级/空向量；拒绝把索引标记为语义索引")
    dim = len(first_vectors[0])
    if settings.qdrant_url:
        await vector_store.recreate_collection(dim)
    for org in {c.organization_id for c in chunks}:
        vector_store.clear_local(org)

    total = 0
    pending = list(chunks)
    while pending:
        batch = pending[:batch_size]
        pending = pending[batch_size:]
        vectors, provider_name, degraded = await embedding_service.embed_texts(
            [c.snippet for c in batch])
        if degraded or any(len(v) != dim for v in vectors):
            raise SystemExit("重建过程中 embedding 维度/provider 发生变化，已中止")
        points = [{"id": c.id, "vector": v,
                   "payload": {"document_id": c.document_id, "chunk_id": c.id,
                               "organization_id": c.organization_id}}
                  for c, v in zip(batch, vectors)]
        await vector_store.upsert(batch[0].organization_id, points, dim)
        total += len(points)
    return {"documents": len(docs), "chunks": total, "provider": provider_name,
            "dimension": dim, "degraded": False}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--organization-id", default="")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if not args.all and not args.organization_id:
        raise SystemExit("必须指定 --organization-id 或 --all")
    result = asyncio.run(rebuild(args.organization_id or None))
    print(result)
    if result.get("degraded"):
        raise SystemExit("embedding 仍为降级模式，索引不可标记为语义索引")


if __name__ == "__main__":
    main()
