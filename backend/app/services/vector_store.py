"""向量存储：Qdrant（HTTP REST）优先，未配置时使用本地持久化索引。

本地索引是真实可用的精确余弦检索（非 mock），适用于单实例与中小规模；
生产多副本/大规模请配置 Qdrant。两种后端的 payload 结构一致。
"""
from __future__ import annotations

import json
import math
import threading
from pathlib import Path
from typing import Dict, List, Optional

import httpx

from app.core.config import settings


class VectorStoreUnavailable(Exception):
    pass


_lock = threading.Lock()


def _local_file(org_id: str) -> Path:
    settings.vector_path.mkdir(parents=True, exist_ok=True)
    return settings.vector_path / f"{org_id}.json"


def _load_local(org_id: str) -> List[dict]:
    path = _local_file(org_id)
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def _save_local(org_id: str, entries: List[dict]) -> None:
    path = _local_file(org_id)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _cosine(a: List[float], b: List[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


async def _qdrant_ready() -> bool:
    if not settings.qdrant_url:
        return False
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            resp = await client.get(f"{settings.qdrant_url.rstrip('/')}/collections")
            return resp.status_code == 200
    except Exception:  # noqa: BLE001
        return False


async def collection_dim() -> Optional[int]:
    if not settings.qdrant_url:
        return None
    base = settings.qdrant_url.rstrip("/")
    headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
    try:
        async with httpx.AsyncClient(timeout=5, headers=headers) as client:
            info = await client.get(f"{base}/collections/{settings.qdrant_collection}")
            if info.status_code != 200:
                return None
            config = (info.json().get("result") or {}).get("config") or {}
            vectors = (config.get("params") or {}).get("vectors") or {}
            size = vectors.get("size") if isinstance(vectors, dict) else None
            return int(size) if size else None
    except Exception:  # noqa: BLE001
        return None


async def ensure_collection(dim: int) -> bool:
    """确保 Qdrant collection 存在且维度一致；维度不一致时显式失败，禁止混用向量。"""
    if not settings.qdrant_url:
        return False
    base = settings.qdrant_url.rstrip("/")
    headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
    try:
        async with httpx.AsyncClient(timeout=10, headers=headers) as client:
            info = await client.get(f"{base}/collections/{settings.qdrant_collection}")
            if info.status_code == 200:
                actual = await collection_dim()
                if actual and actual != dim:
                    raise VectorStoreUnavailable(
                        f"Qdrant collection 维度 {actual} 与当前 embedding 维度 {dim} 不一致；"
                        "必须执行重建脚本后再检索")
                return True
            resp = await client.put(
                f"{base}/collections/{settings.qdrant_collection}",
                json={"vectors": {"size": dim, "distance": "Cosine"}},
            )
            return resp.status_code in (200, 201)
    except VectorStoreUnavailable:
        raise
    except Exception:  # noqa: BLE001
        return False


async def recreate_collection(dim: int) -> bool:
    """显式重建 collection；仅由离线重建脚本/管理员操作调用。"""
    if not settings.qdrant_url:
        return False
    base = settings.qdrant_url.rstrip("/")
    headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
    async with httpx.AsyncClient(timeout=30, headers=headers) as client:
        await client.delete(f"{base}/collections/{settings.qdrant_collection}")
        resp = await client.put(
            f"{base}/collections/{settings.qdrant_collection}",
            json={"vectors": {"size": dim, "distance": "Cosine"}},
        )
        return resp.status_code in (200, 201)


def clear_local(org_id: str) -> None:
    with _lock:
        _save_local(org_id, [])


async def upsert(org_id: str, points: List[dict], dim: int) -> str:
    """points: [{id, vector, payload}]；返回后端标识。"""
    if settings.qdrant_url and await ensure_collection(dim):
        base = settings.qdrant_url.rstrip("/")
        headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
        async with httpx.AsyncClient(timeout=30, headers=headers) as client:
            resp = await client.put(
                f"{base}/collections/{settings.qdrant_collection}/points?wait=true",
                json={"points": points},
            )
            if resp.status_code not in (200, 201):
                raise VectorStoreUnavailable(f"Qdrant upsert 失败: {resp.status_code}")
        return "qdrant"

    with _lock:
        entries = _load_local(org_id)
        by_id = {e["id"]: e for e in entries}
        for point in points:
            by_id[point["id"]] = point
        _save_local(org_id, list(by_id.values()))
    return "local"


async def search(org_id: str, vector: List[float], top_k: int,
                 filters: Optional[Dict[str, str]] = None) -> List[dict]:
    if settings.qdrant_url and await ensure_collection(len(vector)):
        base = settings.qdrant_url.rstrip("/")
        headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
        must = [{"key": k, "match": {"value": v}} for k, v in (filters or {}).items()]
        body = {
            "vector": vector,
            "limit": top_k,
            "with_payload": True,
            "filter": {"must": must} if must else None,
        }
        async with httpx.AsyncClient(timeout=20, headers=headers) as client:
            resp = await client.post(
                f"{base}/collections/{settings.qdrant_collection}/points/search", json=body
            )
            resp.raise_for_status()
            return [{"id": r["id"], "score": r["score"], "payload": r.get("payload", {})}
                    for r in resp.json().get("result", [])]

    with _lock:
        entries = _load_local(org_id)
    results = []
    for entry in entries:
        payload = entry.get("payload", {})
        if any(payload.get(k) != v for k, v in (filters or {}).items()):
            continue
        results.append({"id": entry["id"], "score": _cosine(vector, entry["vector"]),
                        "payload": payload})
    results.sort(key=lambda r: r["score"], reverse=True)
    return results[:top_k]


async def delete_document(org_id: str, document_id: str) -> str:
    if settings.qdrant_url:
        base = settings.qdrant_url.rstrip("/")
        headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
        async with httpx.AsyncClient(timeout=20, headers=headers) as client:
            await client.post(
                f"{base}/collections/{settings.qdrant_collection}/points/delete?wait=true",
                json={"filter": {"must": [{"key": "document_id", "match": {"value": document_id}}]}},
            )
        return "qdrant"
    with _lock:
        entries = [e for e in _load_local(org_id)
                   if e.get("payload", {}).get("document_id") != document_id]
        _save_local(org_id, entries)
    return "local"


def stats(org_id: str) -> dict:
    entries = _load_local(org_id)
    return {"backend": "qdrant" if settings.qdrant_url else "local",
            "local_points": len(entries)}
