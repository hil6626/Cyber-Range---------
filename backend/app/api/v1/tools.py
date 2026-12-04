"""工具池 API：注册、启停、受控执行与执行记录。"""
from __future__ import annotations

import shutil
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found, validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.ai import RegisteredTool
from app.models.red import ToolExecution
from app.services import tool_executor

router = APIRouter(prefix="/tools", tags=["工具池"])


class ToolCreate(BaseModel):
    tool_key: str = Field(min_length=2, max_length=80, pattern="^[a-z0-9_\\-]+$")
    name: str = Field(min_length=1, max_length=120)
    category: str = "passive_analysis"
    description: str = ""
    kind: str = Field(default="builtin", pattern="^(builtin|binary|script)$")
    entrypoint: str = ""
    enabled: bool = True
    config: dict = {}


class ToolUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    entrypoint: Optional[str] = None
    config: Optional[dict] = None


class ToolRunRequest(BaseModel):
    target: dict
    params: dict = {}
    task_type: str = ""


def _availability(tool: RegisteredTool) -> dict:
    if tool.kind in ("builtin", "script"):
        if tool.kind == "script" and tool.entrypoint:
            from pathlib import Path
            base = Path(__file__).resolve().parents[2] / "tool_scripts"
            exists = (base / tool.entrypoint).exists()
            return {"available": exists, "detail": "脚本已就绪" if exists else "脚本文件缺失"}
        return {"available": tool.enabled, "detail": "内置探针"}
    if tool.kind == "binary":
        path = shutil.which(tool.entrypoint or tool.tool_key)
        return {"available": bool(path), "detail": path or f"未安装 {tool.entrypoint or tool.tool_key}"}
    return {"available": False, "detail": "未知类型"}


def _dict(tool: RegisteredTool) -> dict:
    return {"id": tool.id, "tool_key": tool.tool_key, "name": tool.name, "category": tool.category,
            "description": tool.description, "kind": tool.kind, "entrypoint": tool.entrypoint,
            "enabled": tool.enabled, "config": tool.config,
            "availability": _availability(tool)}


@router.get("")
async def list_tools(principal: dict = Depends(require_permission("red.assets.read")),
                     db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == principal["organization_id"])
        .order_by(RegisteredTool.category, RegisteredTool.tool_key)
    )).scalars().all()
    return ok({"items": [_dict(t) for t in rows], "total": len(rows)})


@router.get("/categories")
async def tool_categories(principal: dict = Depends(require_permission("red.assets.read")),
                          db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == principal["organization_id"])
    )).scalars().all()
    categories: dict = {}
    for tool in rows:
        categories.setdefault(tool.category, []).append(tool.tool_key)
    return ok([{"category": k, "tool_keys": v, "count": len(v)} for k, v in categories.items()])


@router.get("/contract")
async def tool_contract(principal: dict = Depends(require_permission("red.assets.read"))):
    return ok({
        "input": {
            "task_id": "uuid", "tool_key": "string",
            "target": {"asset_id": "uuid", "host": "string", "port": "int", "protocol": "http|https"},
            "params": {"template_ids": [], "payloads": [], "rate_limit": 10,
                       "timeout": 30, "extra_args": "禁用"},
            "knowledge_refs": [],
            "output_require": {"return_raw": True, "structured": True, "capture_pcap": False},
        },
        "output": {
            "task_id": "uuid", "status": "success|failed|timeout",
            "raw_output": "string", "structured_result": {},
            "evidence_files": [{"type": "json", "path": "evidence_id"}],
            "summary": "string", "error_code": "string",
        },
        "boundary": "执行前强制校验授权白名单、运行时熔断、策略与速率；不提供利用/横向能力。",
    })


@router.post("", status_code=201)
async def create_tool(payload: ToolCreate,
                      principal: dict = Depends(require_permission("red.tools.manage")),
                      db: AsyncSession = Depends(get_db)):
    existing = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == principal["organization_id"],
                                     RegisteredTool.tool_key == payload.tool_key)
    )).scalar_one_or_none()
    if existing:
        raise validation_error("tool_key 已存在")
    tool = RegisteredTool(organization_id=principal["organization_id"], **payload.model_dump())
    db.add(tool)
    await db.commit()
    await db.refresh(tool)
    return ok(_dict(tool), code="CREATED")


@router.put("/{tool_key}")
async def update_tool(tool_key: str, payload: ToolUpdate,
                      principal: dict = Depends(require_permission("red.tools.manage")),
                      db: AsyncSession = Depends(get_db)):
    tool = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == principal["organization_id"],
                                     RegisteredTool.tool_key == tool_key)
    )).scalar_one_or_none()
    if tool is None:
        raise not_found("工具")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(tool, key, value)
    await db.commit()
    await db.refresh(tool)
    return ok(_dict(tool), message="工具配置已更新")


@router.post("/{tool_key}/run")
async def run_tool(tool_key: str, payload: ToolRunRequest,
                   principal: dict = Depends(require_permission("red.tools.execute")),
                   db: AsyncSession = Depends(get_db)):
    result = await tool_executor.execute(db, principal, tool_key, payload.target,
                                         payload.params, task_type=payload.task_type or None)
    return ok(result, message=f"执行状态：{result['status']}")


@router.get("/executions")
async def list_executions(limit: int = 100, plan_id: Optional[str] = None,
                          principal: dict = Depends(require_permission("red.evidence.read")),
                          db: AsyncSession = Depends(get_db)):
    stmt = select(ToolExecution).where(ToolExecution.organization_id == principal["organization_id"])
    if plan_id:
        stmt = stmt.where(ToolExecution.plan_id == plan_id)
    rows = (await db.execute(stmt.order_by(ToolExecution.created_at.desc()).limit(min(limit, 500)))).scalars().all()
    return ok([{"execution_id": e.id, "task_id": e.task_id, "plan_id": e.plan_id,
                "tool_key": e.tool_key, "target": f"{e.target_host}:{e.target_port}",
                "status": e.status, "duration_ms": e.duration_ms, "error_code": e.error_code,
                "evidence_id": e.evidence_id, "created_at": e.created_at,
                "summary": (e.structured_result or {}).get("summary", "")} for e in rows])
