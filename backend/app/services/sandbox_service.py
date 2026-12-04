"""移动样本隔离沙箱编排：对接外部推荐编排服务的真实 HTTP 客户端。

平台不内置完整 Android 动态执行；推荐 MobSF/企业移动沙箱或隔离模拟器/真机农场作为
外部编排器，平台负责授权、隔离上传、任务编排和证据回流。
未配置编排服务时，提交样本明确返回 SANDBOX_UNAVAILABLE，状态查询返回 unconfigured，
不伪造执行成功。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, validation_error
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
        raise validation_error("缺少样本内容：请在页面选择文件，前端会以 sample_base64 提交")
    if "," in sample and sample.strip().lower().startswith("data:"):
        sample = sample.split(",", 1)[1]
    try:
        raw = base64.b64decode(sample, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise validation_error("sample_base64 不是合法的 Base64 内容") from exc
    if not raw:
        raise validation_error("样本内容为空")
    if len(raw) > settings.max_upload_bytes:
        raise validation_error(f"样本超过上限 {settings.max_upload_bytes} 字节")

    nodes = await list_nodes(db, principal["organization_id"])
    requested_node_id = payload.get("node_id") or ""
    node: Optional[SandboxNode] = None
    if requested_node_id:
        node = next((n for n in nodes if n.id == requested_node_id), None)
        if node is None:
            raise not_found("沙箱节点")
    elif nodes:
        node = next((n for n in nodes if n.status in ("online", "ready", "unknown")), nodes[0])

    endpoint = (node.endpoint if node and node.endpoint.startswith(("http://", "https://"))
                else settings.sandbox_orchestrator_url)
    if not endpoint:
        raise SandboxUnavailable("沙箱编排服务未配置，无法执行样本；请先配置编排服务或为节点填写 endpoint")

    digest = hashlib.sha256(raw).hexdigest()
    expected = (payload.get("sample_sha256") or "").strip().lower()
    if expected and expected != digest:
        raise validation_error("sample_sha256 与实际样本不一致，请重新选择文件")
    run = SandboxRun(
        organization_id=principal["organization_id"], node_id=node.id if node else None,
        sample_name=(payload.get("sample_name") or "sample.apk")[:200], sample_sha256=digest,
        status="submitted", requested_by=principal["user_id"],
        started_at=datetime.now(timezone.utc),
    )
    db.add(run)
    await db.commit()
    await db.refresh(run)
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{endpoint.rstrip('/')}/runs",
                json={"run_id": run.id, "node_id": node.id if node else None,
                      "sample_name": run.sample_name, "sample_sha256": digest,
                      "sample_base64": sample,
                      "limits": {"cpu": 2, "memory_mb": 2048, "outbound": "deny",
                                 "network_profile": "isolated"}},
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
    run.result = {"remote": data, "node_id": node.id if node else None,
                  "orchestrator": endpoint.rstrip("/")}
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


_FINAL_STATUSES = {"completed", "failed", "cancelled", "timeout"}


async def refresh_run(db: AsyncSession, organization_id: str, run_id: str) -> dict:
    """从外部编排器同步状态与证据；不把本地 submitted 当成已完成。"""
    run = await get_run(db, organization_id, run_id)
    nodes = await list_nodes(db, organization_id)
    node = next((n for n in nodes if n.id == run.node_id), None)
    endpoint = (node.endpoint if node and node.endpoint.startswith(("http://", "https://"))
                else settings.sandbox_orchestrator_url)
    if not endpoint:
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": "未配置沙箱编排服务"}
    if run.status in _FINAL_STATUSES:
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": "本地任务已到终态，未重复查询外部"}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(f"{endpoint.rstrip('/')}/runs/{run.id}")
    except Exception as exc:  # noqa: BLE001
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": f"外部查询失败: {exc.__class__.__name__}"}
    if resp.status_code >= 400:
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": f"外部返回 {resp.status_code}"}
    try:
        data = resp.json()
    except ValueError:
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": "外部返回不是 JSON"}
    if not isinstance(data, dict):
        return {"run_id": run.id, "status": run.status, "synced": False,
                "detail": "外部返回不是对象"}
    remote_status = str(data.get("status") or run.status)[:20]
    run.status = remote_status
    run.result = {**(run.result or {}), "remote": data,
                  "orchestrator": endpoint.rstrip("/")}
    evidence = data.get("evidence_ids") or data.get("evidence") or []
    if isinstance(evidence, list):
        merged = list(run.evidence_ids or [])
        for item in evidence:
            if item not in merged:
                merged.append(item)
        run.evidence_ids = merged
    if remote_status in _FINAL_STATUSES:
        run.finished_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(run)
    return {"run_id": run.id, "status": run.status, "synced": True,
            "evidence_ids": run.evidence_ids,
            "finished_at": run.finished_at}
