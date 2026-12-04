"""Embedding 提供方：外部 OpenAI 兼容接口 / Ollama / 本地确定性哈希降级。

返回 (vectors, provider, degraded)。降级模式必须由调用方在结果中标注，
不得把本地哈希向量说成语义模型向量。
"""
from __future__ import annotations

import hashlib
import math
import re
from typing import List, Tuple

import httpx

from app.core.config import settings
from app.core.exceptions import service_unavailable


def _tokens(text: str) -> List[str]:
    text = text.lower()
    latin = re.findall(r"[a-z0-9_][a-z0-9_.\-/]{1,40}", text)
    cjk = re.findall(r"[\u4e00-\u9fff]", text)
    return latin + cjk


def _local_hash_embed(texts: List[str], dim: int) -> List[List[float]]:
    vectors: List[List[float]] = []
    for text in texts:
        vec = [0.0] * dim
        tokens = _tokens(text)
        for token in tokens:
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "big") % dim
            sign = 1.0 if digest[4] % 2 == 0 else -1.0
            vec[idx] += sign * (1.0 + math.log1p(len(token)))
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        vectors.append([v / norm for v in vec])
    return vectors


async def embed_texts(texts: List[str]) -> Tuple[List[List[float]], str, bool]:
    provider = settings.embedding_provider.lower()
    if provider == "openai" and not settings.allow_external_embedding_egress:
        raise service_unavailable("MODEL_UNAVAILABLE",
                                  "外部 embedding 未开启 allow_external_embedding_egress；"
                                  "请改用 Ollama 本地 embedding 或显式开启")
    if provider in ("auto", "openai") and settings.model_gateway_base_url and settings.model_gateway_api_key \
            and settings.allow_external_embedding_egress:
        base = settings.model_gateway_base_url.rstrip("/")
        if not base.endswith("/v1"):
            base += "/v1"
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.post(
                    f"{base}/embeddings",
                    headers={"Authorization": f"Bearer {settings.model_gateway_api_key}"},
                    json={"model": "text-embedding-3-small", "input": texts},
                )
                resp.raise_for_status()
                data = resp.json()["data"]
                return [row["embedding"] for row in data], "openai-compatible", False
        except Exception as exc:  # noqa: BLE001
            if provider == "openai":
                raise service_unavailable("MODEL_UNAVAILABLE", f"Embedding 调用失败: {exc.__class__.__name__}") from exc

    if provider in ("auto", "ollama") and settings.ollama_base_url and settings.ollama_embedding_model:
        base = settings.ollama_base_url.rstrip("/")
        vectors: List[List[float]] = []
        try:
            async with httpx.AsyncClient(timeout=60) as client:
                resp = await client.post(
                    f"{base}/api/embed",
                    json={"model": settings.ollama_embedding_model, "input": texts},
                )
                resp.raise_for_status()
                vectors = resp.json().get("embeddings") or []
                if not vectors:
                    raise ValueError("Ollama /api/embed 未返回向量")
            return vectors, f"ollama:{settings.ollama_embedding_model}", False
        except Exception as exc:  # noqa: BLE001
            if provider == "ollama":
                raise service_unavailable("MODEL_UNAVAILABLE", f"Ollama Embedding 调用失败: {exc.__class__.__name__}") from exc

    return _local_hash_embed(texts, settings.embedding_dim), "local-hash(degraded,非语义模型)", True


async def embed_query(text: str) -> Tuple[List[float], str, bool]:
    vectors, provider, degraded = await embed_texts([text])
    return vectors[0], provider, degraded
