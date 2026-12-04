"""集成服务真实健康检查。

原则：健康状态只来自实际探测；配置存在但未联调时返回 degraded/unavailable，
不把“已配置”写成“healthy”。不输出连接串、口令或令牌。
"""
from __future__ import annotations

import asyncio
import socket
from urllib.parse import urlparse

import httpx

from app.core.config import settings
from app.services import redis_service, sandbox_service, storage_service


def _item(name: str, configured: bool, healthy: bool, detail: str, **extra) -> dict:
    return {"name": name, "configured": configured, "healthy": healthy,
            "status": "healthy" if healthy else ("unavailable" if configured else "disabled"),
            "detail": detail, **extra}


async def _http_probe(url: str, *, headers: dict | None = None, timeout: float = 2.0) -> dict:
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url, headers=headers)
        return {"http_status": resp.status_code, "ok": 200 <= resp.status_code < 300}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": exc.__class__.__name__}


async def _qdrant() -> dict:
    if not settings.qdrant_url:
        return _item("qdrant", False, False, "未配置 QDRANT_URL，向量检索降级")
    headers = {"api-key": settings.qdrant_api_key} if settings.qdrant_api_key else {}
    result = await _http_probe(
        f"{settings.qdrant_url.rstrip('/')}/collections/{settings.qdrant_collection}",
        headers=headers,
    )
    if result.get("ok"):
        return _item("qdrant", True, True, "collection 查询成功",
                     http_status=result.get("http_status"))
    return _item("qdrant", True, False,
                 f"collection 查询失败: {result.get('error') or 'HTTP ' + str(result.get('http_status'))}")


async def _s3() -> dict:
    result = await asyncio.to_thread(storage_service.s3_health)
    extra = {"bucket": result.get("bucket")} if result.get("bucket") else {}
    return _item("s3", bool(result.get("configured")), bool(result.get("healthy")),
                 str(result.get("detail") or ""), **extra)


async def _redis() -> dict:
    result = await redis_service.ping()
    configured = bool(result.get("configured"))
    healthy = result.get("status") == "healthy"
    detail = result.get("detail") or ("PING 成功" if healthy else result.get("status", "unavailable"))
    return _item("redis", configured, healthy, str(detail))


async def _sandbox() -> dict:
    result = await sandbox_service.health()
    configured = result.get("status") != "unconfigured"
    healthy = result.get("status") == "online"
    detail = result.get("detail") or result.get("status", "")
    return _item("sandbox", configured, healthy, str(detail),
                 orchestrator_status=result.get("status"))


async def _model_gateway() -> dict:
    base = settings.model_gateway_base_url or settings.ollama_base_url
    if not base:
        return _item("model_gateway", False, False, "未配置模型网关或本地 Ollama")
    if settings.model_gateway_base_url:
        result = await _http_probe(base.rstrip("/") + "/")
        healthy = bool(result.get("ok"))
        return _item("model_gateway", True, healthy,
                     "网关根路径可达" if healthy else f"探测失败: {result.get('error') or result.get('http_status')}",
                     mode="external_gateway")
    result = await _http_probe(base.rstrip("/") + "/api/tags")
    healthy = bool(result.get("ok"))
    return _item("model_gateway", True, healthy,
                 "Ollama /api/tags 成功" if healthy else f"Ollama 探测失败: {result.get('error') or result.get('http_status')}",
                 mode="ollama")


async def _neo4j() -> dict:
    if not settings.neo4j_uri:
        return _item("neo4j", False, False, "未配置 NEO4J_URI，图能力未启用")

    def _tcp() -> bool:
        parsed = urlparse(settings.neo4j_uri)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 7687
        with socket.create_connection((host, port), timeout=3):
            return True

    try:
        reachable = await asyncio.to_thread(_tcp)
    except Exception:  # noqa: BLE001
        reachable = False
    if not reachable:
        return _item("neo4j", True, False, "Neo4j 端口不可达")
    # 平台没有 Neo4j 驱动与图查询实现，端口可达也不能标记 healthy。
    return _item("neo4j", True, False, "TCP 可达，但平台未实现 Neo4j 驱动/图查询")


async def _github() -> dict:
    if not settings.github_token:
        return _item("github", False, False, "未配置 GITHUB_TOKEN，GitHub API 未联调",
                     mode="token_required")
    result = await _http_probe(
        f"{settings.github_api_base_url.rstrip('/')}/rate_limit",
        headers={"Authorization": f"Bearer {settings.github_token}",
                 "Accept": "application/vnd.github+json"},
        timeout=3.0,
    )
    if result.get("ok"):
        return _item("github", True, True, "GitHub /rate_limit 调用成功", mode="api_check")
    return _item("github", True, False,
                 f"GitHub /rate_limit 失败: {result.get('error') or 'HTTP ' + str(result.get('http_status'))}",
                 mode="api_check")


async def collect() -> list[dict]:
    """并发探测所有外部集成；单项失败不会中断其他检查。"""
    results = await asyncio.gather(
        _redis(), _qdrant(), _s3(), _sandbox(), _model_gateway(), _neo4j(), _github(),
        return_exceptions=True,
    )
    normalized: list[dict] = []
    for name, result in zip(
        ("redis", "qdrant", "s3", "sandbox", "model_gateway", "neo4j", "github"), results
    ):
        if isinstance(result, Exception):
            normalized.append(_item(name, False, False, f"探针异常: {result.__class__.__name__}"))
        else:
            normalized.append(result)
    return normalized
