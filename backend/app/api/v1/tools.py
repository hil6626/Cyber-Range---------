"""工具注册中心 API。

仅支持授权范围内的防御性检查/配置核查/被动分析/证据整理类工具；
不提供自动化 EXP、绕过防护、横向移动或自主攻击链工具入口。
"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.services import tool_service

router = APIRouter(prefix="/tools", tags=["工具管理"])


def _tool_dict(t) -> dict:
    return {
        "id": t.id, "tool_key": t.tool_key, "name": t.name, "category": t.category,
        "description": t.description, "kind": t.kind, "entrypoint": t.entrypoint,
        "enabled": t.enabled, "config": t.config,
    }


@router.get("")
async def list_tools(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    items = await tool_service.list_tools(db, principal["organization_id"])
    return ok({"items": [_tool_dict(t) for t in items]})


@router.post("", status_code=201)
async def register_tool(payload: dict,
                        principal: dict = Depends(require_permission("ai.agent.configure")),
                        db: AsyncSession = Depends(get_db)):
    tool = await tool_service.register_tool(db, principal, payload)
    return ok(_tool_dict(tool), code="CREATED", message="工具已登记")


@router.get("/categories")
async def categories(principal: dict = Depends(get_current_principal)):
    return ok(tool_service.ALLOWED_CATEGORIES)


@router.get("/contract")
async def contract(principal: dict = Depends(get_current_principal)):
    return ok({"input": tool_service.INPUT_PROTOCOL, "result": tool_service.RESULT_PROTOCOL,
               "note": "执行器在授权与策略门禁后按此结构调度；当前执行 Worker 未接入"})
