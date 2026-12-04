"""Redis 协调层：分布式锁、短缓存与健康状态。

Redis 不是永久任务存储；任务真相仍保存在 PostgreSQL 队列表/任务表。这里只提供
跨实例互斥、速率协调与可重建缓存，Redis 不可用时调用方必须自行降级。
"""
from __future__ import annotations

import asyncio
import time
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from app.core.config import settings

try:
    import redis.asyncio as redis_asyncio
except ImportError:  # pragma: no cover
    redis_asyncio = None


def configured() -> bool:
    return bool(settings.redis_url and redis_asyncio)


def _client():
    if not configured():
        return None
    return redis_asyncio.from_url(settings.redis_url, encoding="utf-8", decode_responses=True)


async def ping() -> dict:
    if not configured():
        return {"configured": False, "status": "disabled", "detail": "未配置 REDIS_URL"}
    client = _client()
    try:
        await client.ping()
        return {"configured": True, "status": "healthy"}
    except Exception as exc:  # noqa: BLE001
        return {"configured": True, "status": "unavailable", "detail": exc.__class__.__name__}
    finally:
        await client.aclose()


async def acquire_lock(key: str, ttl_seconds: int = 30, owner: Optional[str] = None) -> Optional[str]:
    if not configured():
        return None
    token = owner or str(uuid.uuid4())
    client = _client()
    try:
        ok = await client.set(f"lock:{key}", token, nx=True, ex=max(1, int(ttl_seconds)))
        return token if ok else None
    finally:
        await client.aclose()


async def release_lock(key: str, token: str) -> bool:
    if not configured() or not token:
        return False
    client = _client()
    script = ("if redis.call('get', KEYS[1]) == ARGV[1] then "
              "return redis.call('del', KEYS[1]) else return 0 end")
    try:
        return bool(await client.eval(script, 1, f"lock:{key}", token))
    finally:
        await client.aclose()


@asynccontextmanager
async def leader_lock(key: str, ttl_seconds: int = 60) -> AsyncIterator[bool]:
    """定时任务领导者锁：没有 Redis 时退化为单实例执行，返回 True。"""
    token = await acquire_lock(key, ttl_seconds)
    if not configured():
        yield True
        return
    if token is None:
        yield False
        return
    try:
        yield True
    finally:
        await release_lock(key, token)


async def set_cache(key: str, value: str, ttl_seconds: int = 300) -> bool:
    if not configured():
        return False
    client = _client()
    try:
        await client.set(f"cache:{key}", value, ex=max(1, int(ttl_seconds)))
        return True
    finally:
        await client.aclose()


async def get_cache(key: str) -> Optional[str]:
    if not configured():
        return None
    client = _client()
    try:
        return await client.get(f"cache:{key}")
    finally:
        await client.aclose()


async def consume_rate_limit(key: str, limit: int, window_seconds: int = 60) -> dict:
    """跨实例固定窗口限速；Redis 不可用时返回 allowed=True, degraded=True。

    调用方必须把 degraded=true 暴露给监控/告警，不能把降级当成全局限速已生效。
    """
    if limit <= 0:
        return {"allowed": True, "degraded": False, "remaining": None}
    if not configured():
        return {"allowed": True, "degraded": True, "remaining": None}
    client = _client()
    bucket = f"rate:{key}:{int(time.time()) // max(1, window_seconds)}"
    script = ("local current = redis.call('incr', KEYS[1]); "
              "if current == 1 then redis.call('expire', KEYS[1], ARGV[1]) end; "
              "return current")
    try:
        current = int(await client.eval(script, 1, bucket, max(1, window_seconds)))
        return {"allowed": current <= limit, "degraded": False,
                "remaining": max(0, limit - current)}
    finally:
        await client.aclose()
