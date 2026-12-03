"""安卓沙箱编排：对接外部编排服务的真实 HTTP 客户端。

平台仓库不内置模拟器；未配置编排服务时，提交样本明确返回 SANDBOX_UNAVAILABLE，
状态查询返回 unconfigured，不伪造执行成功。
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found
from app.models.red import SandboxNode, SandboxRun


class SandboxUnavailable(AppError):
    def __init__(self, message: str):
        super().__init__("SANDBOX_UNAVAILABLE", message, 503)


async def list_nodes(db: AsyncSession, organization_id: str):
    return (await db.execute(
        select(SandboxNode).where(SandboxNode.organization_id == organization_id)
    )).scalars().all()


async def register_node(db: AsyncSession, principal: dict, payload: dict) -> SandboxNode:
    node = SandboxNode(
        organization_id=principal["organization_id"], name=payload["name"][:120],
        endpoint=payload.get("endpoint", ""), status="unknown",
        capacity=int(payload.get("capacity", 1)),
    )
    db.add(node)
    await db.commit()
    await db.refresh(node)
    return node


async def health() -> dict:
    endpoint = settings.sandbox_orchestrator_url
    if not endpoint:
        return {"status": "unconfigured", "detail": "未配置 SANDBOX_ORCHESTRATOR_URL"}
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(f"{endpoint.rstrip('/')}/health")
            return {"status": "online" if resp.status_code == 200 else "degraded",
                    "http_status": resp.status_code}
    except Exception as exc:  # noqa: BLE001
        return {"status": "offline", "detail": exc.__class__.__name__}


async def submit(db: AsyncSession, principal: dict, payload: dict) -> SandboxRun:
    sample = payload.get("sample_base64") or ""
    if not sample:
        raise SandboxUnavailable("缺少样本内容（sample_base64）；平台不允许无样本的模拟提交")
    if not settings.sandbox_orchestrator_url:
        raise SandboxUnavailable("沙箱编排服务未配置，无法执行样本；请先在部署环境配置并注册节点")
    nodes = await list_nodes(db, principal["organization_id"])
    node = nodes[0] if nodes else None
    raw = __import__("base64").b64decode(sample)
    digest = hashlib.sha256(raw).hexdigest()
    run = SandboxRun(
        organization_id=principal["organization_id"], node_id=node.id if node else None,
        sample_name=payload.get("sample_name", "sample.apk")[:200], sample_sha256=digest,
        status="submitted", requested_by=principal["user_id"],
        started_at=datetime.now(timezone.utc),
    )
    db.add(run)
    await db.commit()
    await db.refresh(run)
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{settings.sandbox_orchestrator_url.rstrip('/')}/runs",
                json={"run_id": run.id, "sample_sha256": digest, "sample_base64": sample,
                      "limits": {"cpu": 2, "memory_mb": 2048, "outbound": "deny"}},
            )
            if resp.status_code >= 400:
                raise SandboxUnavailable(f"沙箱编排服务返回 {resp.status_code}")
            data = resp.json()
    except SandboxUnavailable:
        run.status = "failed"
        run.result = {"error": "submit_rejected"}
        await db.commit()
        raise
    except Exception as exc:  # noqa: BLE001
        run.status = "failed"
        run.result = {"error": exc.__class__.__name__}
        await db.commit()
        raise SandboxUnavailable(f"沙箱提交失败: {exc.__class__.__name__}") from exc
    run.status = data.get("status", "queued")
    run.result = {"remote": data}
    await db.commit()
    await db.refresh(run)
    return run


async def get_run(db: AsyncSession, organization_id: str, run_id: str) -> SandboxRun:
    run = (await db.execute(
        select(SandboxRun).where(SandboxRun.id == run_id,
                                 SandboxRun.organization_id == organization_id)
    )).scalar_one_or_none()
    if run is None:
        raise not_found("沙箱任务")
    return run
