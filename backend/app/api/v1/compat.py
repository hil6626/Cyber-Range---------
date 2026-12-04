"""交付规范中的字面 API 兼容层。

这些路径与 canonical 路由复用同一服务与权限校验，不引入第二套业务逻辑；
仅用于兼容前期文档/第三方脚本中约定的 `/api/v1/visual/*`、`/asset/profile`、
`/tool/run`、`/audit/log`、`/risk/list`、`/agent/capability` 等入口。
"""
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import ai, assets, audit, blue, profiles, red
from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.schemas.common import PaginationParams
from app.services import report_service, tool_executor

router = APIRouter(tags=["交付规范兼容入口"])


# ---------------- 资产画像 ----------------

@router.get("/asset/profile")
async def asset_profile_list(
    principal: dict = Depends(require_permission("red.profiles.read")),
    db: AsyncSession = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
):
    return await profiles.list_profiles(
        principal=principal, db=db, params=PaginationParams(page=page, page_size=page_size)
    )


@router.post("/asset/profile/export")
async def asset_profile_export(
    payload: dict,
    principal: dict = Depends(require_permission("blue.reports.export")),
    db: AsyncSession = Depends(get_db),
):
    asset_id = (payload or {}).get("asset_id")
    fmt = ((payload or {}).get("format") or "html").lower()
    if not asset_id:
        return ok({"error": "asset_id 必填"}, code="VALIDATION_ERROR")
    job = await report_service.create_job(db, principal, {
        "report_type": "asset_profile", "format": fmt, "filters": {"asset_id": asset_id},
    })
    export = await report_service.generate(db, principal, job.id)
    return ok({"report_id": export.id, "format": export.format, "size": export.size_bytes,
               "sha256": export.sha256}, message="画像报告已生成")


@router.get("/asset/profile/{profile_id}")
async def asset_profile_detail(
    profile_id: str,
    principal: dict = Depends(require_permission("red.profiles.read")),
    db: AsyncSession = Depends(get_db),
):
    return await profiles.get_profile(profile_id=profile_id, principal=principal, db=db)


# ---------------- 可视化 ----------------

@router.get("/visual/topology")
async def visual_topology(
    principal: dict = Depends(require_permission("red.assets.read")),
    db: AsyncSession = Depends(get_db),
):
    return await assets.topology(principal=principal, db=db)


@router.get("/visual/attack_link/{plan_id}")
async def visual_attack_link(
    plan_id: str,
    principal: dict = Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
):
    data = (await red.attack_graph(principal=principal, db=db)).data
    keep = {f"plan-{plan_id}"}
    nodes = [n for n in data["nodes"] if n["id"] in keep or n["id"].startswith("task-")]
    task_ids = {n["id"] for n in nodes if n["id"].startswith("task-")}
    # 只保留属于该规划的任务节点：通过紧邻边反推
    plan_edges = [e for e in data["edges"] if e.get("source") in keep or e.get("target") in keep]
    linked_tasks = set()
    for e in plan_edges:
        for endpoint in (e.get("source"), e.get("target")):
            if endpoint and endpoint.startswith("task-"):
                linked_tasks.add(endpoint)
    nodes = [n for n in nodes if not n["id"].startswith("task-") or n["id"] in linked_tasks]
    node_ids = {n["id"] for n in nodes}
    edges = [e for e in data["edges"] if e.get("source") in node_ids and e.get("target") in node_ids]
    return ok({"plan_id": plan_id, "nodes": nodes, "edges": edges})


# ---------------- 工具执行 ----------------

@router.post("/tool/run")
async def tool_run(
    payload: dict,
    principal: dict = Depends(require_permission("red.tools.execute")),
    db: AsyncSession = Depends(get_db),
):
    tool_key = (payload or {}).get("tool_key")
    if not tool_key:
        return ok({"error": "tool_key 必填"}, code="VALIDATION_ERROR")
    result = await tool_executor.execute(
        db, principal, tool_key, (payload or {}).get("target") or {}, (payload or {}).get("params") or {}
    )
    return ok(result, message=f"执行状态：{result['status']}")


# ---------------- 审计 / 风险 ----------------

@router.get("/audit/log")
async def audit_log(
    principal: dict = Depends(require_permission("system.audit.read")),
    db: AsyncSession = Depends(get_db),
    limit: int = 50,
    event_type: Optional[str] = Query(default=None),
    result: Optional[str] = Query(default=None),
):
    return await audit.list_events(principal=principal, db=db, limit=limit,
                                   event_type=event_type, result=result)


@router.get("/risk/list")
async def risk_list(
    principal: dict = Depends(require_permission("blue.risks.read")),
    db: AsyncSession = Depends(get_db),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    asset_id: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
):
    return await blue.list_risks(
        principal=principal, db=db, status=status, severity=severity, asset_id=asset_id,
        params=PaginationParams(page=page, page_size=page_size),
    )


# ---------------- Agent 能力配置 ----------------

@router.get("/agent/capability")
async def agent_capability(
    principal: dict = Depends(require_permission("ai.dashboard.read")),
    db: AsyncSession = Depends(get_db),
):
    return await ai.capability(principal=principal, db=db)


@router.put("/agent/capability")
async def update_agent_capability(
    payload: dict,
    principal: dict = Depends(require_permission("ai.agent.configure")),
    db: AsyncSession = Depends(get_db),
):
    return await ai.update_capability(payload=payload, principal=principal, db=db)
