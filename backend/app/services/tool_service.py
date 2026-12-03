"""工具注册中心服务。

边界：仅登记授权范围内的防御性检查、配置核查、被动分析、证据整理类工具；
不提供自动化 EXP、绕过防护、横向移动、自主攻击链工具入口。
工具实际执行由受控执行器在授权与策略门禁后调度；当前执行器 Worker 未接入（NOT RUN）。

标准调用/回传协议（执行器对齐此结构，见 INPUT_PROTOCOL / RESULT_PROTOCOL）：
- 入参：task_id、tool_key、target、params、knowledge_refs、output_require
- 回传：task_id、status、raw_output、structured_result、evidence_files、summary
"""
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, validation_error
from app.models.ai import RegisteredTool

ALLOWED_CATEGORIES: List[dict] = [
    {"key": "defensive_assessment", "name": "防御性检查"},
    {"key": "configuration_review", "name": "配置核查"},
    {"key": "passive_analysis", "name": "被动分析"},
    {"key": "evidence_collection", "name": "证据整理"},
]

CATEGORY_KEYS = {c["key"] for c in ALLOWED_CATEGORIES}

INPUT_PROTOCOL = {
    "task_id": "str 关联规划子任务",
    "tool_key": "str 注册工具键",
    "target": {"host": "str", "port": "int", "protocol": "str"},
    "params": {"template_ids": "list", "payloads": "list", "rate_limit": "int",
               "timeout": "int", "extra_args": "str"},
    "knowledge_refs": [{"knowledge_id": "str", "source_type": "str", "confidence": "float"}],
    "output_require": {"return_raw": "bool", "structured": "bool", "capture_pcap": "bool"},
}

RESULT_PROTOCOL = {
    "task_id": "str",
    "status": "success / failed / timeout",
    "raw_output": "str 原始 stdout/stderr",
    "structured_result": "object",
    "evidence_files": [{"type": "str", "path": "str"}],
    "summary": "str 供 Agent 决策的简短结论",
}


async def list_tools(db: AsyncSession, org_id: str):
    result = await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == org_id)
    )
    return result.scalars().all()


async def register_tool(db: AsyncSession, principal: dict, payload: dict) -> RegisteredTool:
    category = payload.get("category", "")
    if category not in CATEGORY_KEYS:
        raise validation_error("工具类别不在允许范围内")
    tool = RegisteredTool(
        organization_id=principal["organization_id"],
        tool_key=payload["tool_key"],
        name=payload["name"],
        category=category,
        description=payload.get("description", ""),
        kind=payload.get("kind", "builtin"),
        entrypoint=payload.get("entrypoint", ""),
        enabled=payload.get("enabled", True),
        config=payload.get("config", {}),
    )
    db.add(tool)
    await db.commit()
    await db.refresh(tool)
    return tool


async def get_tool(db: AsyncSession, org_id: str, tool_id: str) -> RegisteredTool:
    result = await db.execute(
        select(RegisteredTool).where(RegisteredTool.id == tool_id, RegisteredTool.organization_id == org_id)
    )
    tool = result.scalar_one_or_none()
    if tool is None:
        raise not_found("工具")
    return tool
