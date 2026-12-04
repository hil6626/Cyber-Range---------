"""红方操作台 API：真实总览、执行记录、资产拓扑与规划链路（只读可视化）。"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.models.blue import RiskRecord
from app.models.red import (
    AgentPlan,
    AgentTask,
    AgentTaskDependency,
    Asset,
    AssetProfile,
    AssetService,
    EvidenceRecord,
    ToolExecution,
)

router = APIRouter(prefix="/red", tags=["红方操作台"])


@router.get("/dashboard/overview")
async def overview(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    assets = await db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org))
    plans = await db.scalar(select(func.count()).select_from(AgentPlan).where(AgentPlan.organization_id == org))
    evidence = await db.scalar(select(func.count()).select_from(EvidenceRecord).where(EvidenceRecord.organization_id == org))
    tasks = await db.scalar(select(func.count()).select_from(AgentTask).where(AgentTask.organization_id == org))
    running = await db.scalar(select(func.count()).select_from(AgentPlan)
                              .where(AgentPlan.organization_id == org, AgentPlan.status == "running"))
    awaiting = await db.scalar(select(func.count()).select_from(AgentPlan)
                               .where(AgentPlan.organization_id == org, AgentPlan.status == "awaiting_approval"))
    profiles = await db.scalar(select(func.count()).select_from(AssetProfile)
                               .where(AssetProfile.organization_id == org))
    risks = await db.scalar(select(func.count()).select_from(RiskRecord)
                            .where(RiskRecord.organization_id == org))
    executions = await db.scalar(select(func.count()).select_from(ToolExecution)
                                 .where(ToolExecution.organization_id == org))
    failed_exec = await db.scalar(select(func.count()).select_from(ToolExecution)
                                  .where(ToolExecution.organization_id == org,
                                         ToolExecution.status == "failed"))
    since = datetime.now(timezone.utc) - timedelta(days=14)
    trend_rows = (await db.execute(
        select(func.date(ToolExecution.created_at), func.count())
        .where(ToolExecution.organization_id == org, ToolExecution.created_at >= since)
        .group_by(func.date(ToolExecution.created_at))
        .order_by(func.date(ToolExecution.created_at))
    )).all()
    return ok({
        "assets": assets or 0, "plans": plans or 0, "evidence": evidence or 0,
        "tasks": tasks or 0, "running_plans": running or 0, "awaiting_approval": awaiting or 0,
        "profiles": profiles or 0, "risks": risks or 0, "executions": executions or 0,
        "failed_executions": failed_exec or 0,
        "trend": [{"date": str(d), "count": c} for d, c in trend_rows],
    })


@router.get("/executions")
async def executions(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    rows = (await db.execute(
        select(ToolExecution).where(ToolExecution.organization_id == org)
        .order_by(ToolExecution.created_at.desc()).limit(200)
    )).scalars().all()
    return ok({"items": [{
        "execution_id": e.id, "tool_key": e.tool_key, "task_id": e.task_id,
        "plan_id": e.plan_id, "target": f"{e.target_host}:{e.target_port}",
        "status": e.status, "duration_ms": e.duration_ms, "exit_code": e.exit_code,
        "error_code": e.error_code, "evidence_id": e.evidence_id,
        "created_at": e.created_at,
    } for e in rows]})


@router.get("/topology")
async def topology(principal: dict = Depends(get_current_principal),
                   db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    assets = (await db.execute(select(Asset).where(Asset.organization_id == org))).scalars().all()
    services = (await db.execute(select(AssetService).where(AssetService.organization_id == org))).scalars().all()
    profiles = (await db.execute(select(AssetProfile).where(AssetProfile.organization_id == org))).scalars().all()
    profile_by_asset = {p.asset_id: p for p in profiles}
    nodes = []
    edges = []
    for asset in assets:
        profile = profile_by_asset.get(asset.id)
        nodes.append({
            "data": {"id": asset.id, "label": asset.name, "type": "asset",
                     "subtype": asset.asset_type, "criticality": asset.criticality,
                     "host": asset.ip_address or asset.hostname,
                     "has_profile": bool(profile)},
        })
    for svc in services:
        node_id = f"svc-{svc.id}"
        nodes.append({"data": {"id": node_id, "label": f"{svc.port}/{svc.protocol}",
                               "type": "service", "service": svc.service_name,
                               "status": svc.status}})
        edges.append({"data": {"id": f"e-svc-{svc.id}", "source": svc.asset_id,
                               "target": node_id, "relation": "exposes"}})
    return ok({"nodes": nodes, "edges": edges,
               "note": "拓扑仅含授权资产与其服务，不含未授权节点"})


@router.get("/attack-graph")
async def attack_graph(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    """攻击链路图：阶段序号、状态归一、耗时、证据数，用于评估过程回放。

    阶段按任务类型映射为 入口→探测→利用→中间状态→拓展→终点，仅描述已发生的事实。
    """
    org = principal["organization_id"]
    plans = (await db.execute(select(AgentPlan).where(AgentPlan.organization_id == org))).scalars().all()

    def _stage(task_type: str, name: str = "") -> tuple[int, str]:
        t = (task_type or "").lower()
        n = (name or "").lower()
        # 先看任务名称（平台仅允许 configuration_review/passive_analysis/evidence_collection 三类）
        if any(k in n for k in ("资产发现", "入口", "recon", "discovery")):
            return 1, "入口"
        if any(k in n for k in ("指纹", "依赖", "探测", "指纹识别")):
            return 2, "探测"
        if any(k in n for k in ("验证", "复现", "利用")):
            return 3, "利用"
        if any(k in n for k in ("证据", "归集", "中间状态", "画像")):
            return 4, "中间状态"
        if any(k in n for k in ("扩展", "拓展", "分支")):
            return 5, "拓展"
        if any(k in n for k in ("复测", "报告", "总结", "终点")):
            return 6, "终点"
        if any(k in t for k in ("asset", "fingerprint", "subdomain", "recon")):
            return 1, "入口"
        if any(k in t for k in ("nuclei", "ffuf", "scan", "probe", "header", "tls", "config")):
            return 2, "探测"
        if any(k in t for k in ("verify", "poc", "exploit")):
            return 3, "利用"
        if any(k in t for k in ("profile", "evidence", "state", "collect")):
            return 4, "中间状态"
        if any(k in t for k in ("branch", "expand", "pivot", "lateral")):
            return 5, "拓展"
        if any(k in t for k in ("report", "recheck", "summary", "review")):
            return 6, "终点"
        return 4, "中间状态"

    def _status(raw: str, result: str, last_error: str) -> str:
        raw = (raw or "").lower()
        if raw in ("completed", "success", "succeeded"):
            return "success"
        if raw in ("failed", "error", "timeout"):
            return "failed"
        if raw in ("skipped", "blocked") or "denied" in (last_error or "").lower():
            return "bypassed"
        if raw in ("running", "executing"):
            return "running"
        if raw in ("planned", "pending", "queued"):
            return "reasoning"
        return raw or "reasoning"

    nodes: list = []
    edges: list = []
    for plan in plans:
        tasks = (await db.execute(
            select(AgentTask).where(AgentTask.plan_id == plan.id).order_by(AgentTask.created_at)
        )).scalars().all()
        stages = [_stage(t.task_type, t.name) for t in tasks]
        nodes.append({
            "id": f"plan-{plan.id}", "label": plan.name, "type": "plan",
            "status": plan.status, "stage": 0,
            "data": {"task_type": plan.task_type, "objective": plan.objective,
                     "task_count": len(tasks), "created_at": plan.created_at.isoformat()
                     if plan.created_at else None},
        })
        task_ids = [t.id for t in tasks]
        timeline = []
        for idx, task in enumerate(tasks):
            stage_no, stage_name = stages[idx]
            started = task.started_at or task.created_at
            finished = task.finished_at
            duration_ms = int((finished - started).total_seconds() * 1000) if finished and started else None
            normalized = _status(task.status, task.result_summary or "", task.last_error or "")
            nodes.append({
                "id": f"task-{task.id}", "label": task.name, "type": "task",
                "plan_id": f"plan-{plan.id}",
                "status": normalized, "raw_status": task.status,
                "stage": stage_no, "stage_name": stage_name, "order": idx,
                "evidence_count": len(task.evidence_ids or []),
                "attempt_count": task.attempt_count, "duration_ms": duration_ms,
                "created_at": task.created_at.isoformat() if task.created_at else None,
                "data": {"task_type": task.task_type, "attempt_count": task.attempt_count,
                         "last_error": task.last_error, "summary": task.result_summary,
                         "prune_reason": task.prune_reason},
            })
            timeline.append({"id": f"task-{task.id}", "label": task.name, "stage": stage_name,
                             "stage_no": stage_no, "status": normalized,
                             "at": (task.started_at or task.created_at).isoformat()
                             if (task.started_at or task.created_at) else None})
            edges.append({"id": f"e-plan-{task.id}", "source": f"plan-{plan.id}",
                          "target": f"task-{task.id}", "relation": "contains", "kind": "business"})
            if task.parent_task_id:
                edges.append({"id": f"e-parent-{task.id}", "source": f"task-{task.parent_task_id}",
                              "target": f"task-{task.id}", "relation": "depends_on", "kind": "business"})
        if task_ids:
            deps = (await db.execute(
                select(AgentTaskDependency).where(AgentTaskDependency.task_id.in_(task_ids))
            )).scalars().all()
            for dep in deps:
                edges.append({"id": f"e-dep-{dep.id}", "source": f"task-{dep.depends_on_task_id}",
                              "target": f"task-{dep.task_id}", "relation": "depends_on", "kind": "business"})
        plan_node = next(n for n in nodes if n["id"] == f"plan-{plan.id}")
        plan_node["data"]["timeline"] = timeline

    return ok({"nodes": nodes, "edges": edges,
               "stages": [{"no": i, "name": n} for i, n in enumerate(
                   ["入口", "探测", "利用", "中间状态", "拓展", "终点"], start=1)],
               "legend": {"reasoning": "AI 推理中", "running": "执行中", "success": "成功",
                          "failed": "失败", "bypassed": "被拦截/跳过"},
               "note": "仅展示经授权与审核的规划/任务/依赖关系，不提供自主攻击路径执行"})
