"""红方操作台 API：总览统计、执行记录、关系路径视图（只读脚手架）。"""
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.models.red import (
    AgentPlan,
    AgentTask,
    AgentTaskDependency,
    Asset,
    EvidenceRecord,
)

router = APIRouter(prefix="/red", tags=["红方操作台"])


@router.get("/dashboard/overview")
async def overview(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    assets = await db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org))
    plans = await db.scalar(select(func.count()).select_from(AgentPlan).where(AgentPlan.organization_id == org))
    evidence = await db.scalar(select(func.count()).select_from(EvidenceRecord).where(EvidenceRecord.organization_id == org))
    return ok({"assets": assets, "plans": plans, "evidence": evidence})


@router.get("/executions")
async def executions(principal: dict = Depends(get_current_principal)):
    return ok({"items": [], "note": "执行记录由可信执行器产生；当前脚手架未接入执行 Worker"})


@router.get("/attack-graph")
async def attack_graph(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    plan_result = await db.execute(select(AgentPlan).where(AgentPlan.organization_id == org))
    plans = plan_result.scalars().all()

    nodes: list = []
    edges: list = []
    for plan in plans:
        nodes.append({
            "id": f"plan-{plan.id}", "label": plan.name, "type": "plan",
            "status": plan.status, "data": {"task_type": plan.task_type, "objective": plan.objective},
        })
        task_result = await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))
        tasks = task_result.scalars().all()
        task_ids = [t.id for t in tasks]
        for task in tasks:
            nodes.append({
                "id": f"task-{task.id}", "label": task.name, "type": "task",
                "status": task.status, "data": {"task_type": task.task_type,
                                                "attempt_count": task.attempt_count},
            })
            edges.append({"id": f"e-plan-{task.id}", "source": f"plan-{plan.id}",
                          "target": f"task-{task.id}", "relation": "contains"})
        if task_ids:
            dep_result = await db.execute(
                select(AgentTaskDependency).where(AgentTaskDependency.task_id.in_(task_ids))
            )
            for dep in dep_result.scalars().all():
                edges.append({"id": f"e-dep-{dep.id}", "source": f"task-{dep.depends_on_task_id}",
                              "target": f"task-{dep.task_id}", "relation": "depends_on"})

    return ok({"nodes": nodes, "edges": edges,
               "note": "仅展示经授权与审核的规划/任务/依赖关系，不提供自主攻击路径执行"})
