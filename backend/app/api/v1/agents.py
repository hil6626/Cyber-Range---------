"""Agent 引擎 API：规划草案、审批、版本、任务控制与事件。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.red import AgentPlan, AgentTask, AgentTaskEvent
from app.schemas.agent import ApproveRequest, PlanCreate, RejectRequest
from app.services import agent_service

router = APIRouter(prefix="/agents", tags=["Agent 引擎"])


def _plan_dict(p: AgentPlan) -> dict:
    return {
        "plan_id": p.id, "name": p.name, "objective": p.objective,
        "task_type": p.task_type, "asset_ids": p.asset_ids,
        "authorization_version": p.authorization_version, "risk_level": p.risk_level,
        "status": p.status, "version": p.version, "constraints": p.constraints,
        "created_at": p.created_at, "approved_at": p.approved_at,
    }


@router.post("/plans", status_code=202)
async def create_plan(
    payload: PlanCreate,
    principal: dict = Depends(require_permission("red.plans.create")),
    db: AsyncSession = Depends(get_db),
):
    plan = await agent_service.create_preview(db, principal, payload.model_dump())
    return ok(_plan_dict(plan), code="ACCEPTED", message="规划草案已生成，待人工审批")


@router.get("/plans")
async def list_plans(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AgentPlan).where(AgentPlan.organization_id == principal["organization_id"])
        .order_by(AgentPlan.created_at.desc())
    )
    return ok([_plan_dict(p) for p in result.scalars().all()])


@router.get("/plans/{plan_id}")
async def get_plan(plan_id: str, principal: dict = Depends(get_current_principal),
                   db: AsyncSession = Depends(get_db)):
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    tasks_result = await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))
    tasks = [{
        "task_id": t.id, "name": t.name, "task_type": t.task_type,
        "status": t.status, "version": t.version,
    } for t in tasks_result.scalars().all()]
    return ok({**_plan_dict(plan), "tasks": tasks})


@router.get("/plans/{plan_id}/queue")
async def plan_queue(plan_id: str, principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    queue = await agent_service.get_plan_queue(db, plan_id, principal["organization_id"])
    return ok(queue)


@router.post("/plans/{plan_id}/approve")
async def approve_plan(
    plan_id: str, payload: ApproveRequest,
    principal: dict = Depends(require_permission("red.plans.approve")),
    db: AsyncSession = Depends(get_db),
):
    plan = await agent_service.approve_plan(db, plan_id, principal, payload.expected_version, payload.comment)
    return ok(_plan_dict(plan), message="规划已审批")


@router.post("/plans/{plan_id}/reject")
async def reject_plan(plan_id: str, payload: RejectRequest,
                      principal: dict = Depends(require_permission("red.plans.approve")),
                      db: AsyncSession = Depends(get_db)):
    plan = await agent_service.reject_plan(db, plan_id, principal, payload.reason)
    return ok(_plan_dict(plan), message="规划已拒绝")


@router.post("/plans/{plan_id}/cancel")
async def cancel_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                      db: AsyncSession = Depends(get_db)):
    plan = await agent_service.cancel_plan(db, plan_id, principal)
    return ok(_plan_dict(plan), message="规划已取消")


@router.get("/tasks")
async def list_tasks(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AgentTask).where(AgentTask.organization_id == principal["organization_id"])
        .order_by(AgentTask.created_at.desc())
    )
    return ok([{
        "task_id": t.id, "plan_id": t.plan_id, "name": t.name,
        "task_type": t.task_type, "status": t.status, "attempt_count": t.attempt_count,
    } for t in result.scalars().all()])


@router.get("/tasks/{task_id}")
async def get_task(task_id: str, principal: dict = Depends(get_current_principal),
                   db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AgentTask).where(AgentTask.id == task_id, AgentTask.organization_id == principal["organization_id"])
    )
    task = result.scalar_one_or_none()
    if task is None:
        return ok({"error": "任务不存在"}, code="RESOURCE_NOT_FOUND")
    events = await db.execute(
        select(AgentTaskEvent).where(AgentTaskEvent.task_id == task.id).order_by(AgentTaskEvent.created_at)
    )
    return ok({
        "task_id": task.id, "plan_id": task.plan_id, "name": task.name,
        "status": task.status, "lease_owner": task.lease_owner,
        "events": [{
            "event_type": e.event_type, "previous_status": e.previous_status,
            "current_status": e.current_status, "actor_id": e.actor_id,
            "created_at": e.created_at,
        } for e in events.scalars().all()],
    })


@router.post("/tasks/{task_id}/{action}")
async def control_task(task_id: str, action: str,
                       principal: dict = Depends(require_permission("red.plans.control")),
                       db: AsyncSession = Depends(get_db)):
    task = await agent_service.control_task(db, task_id, principal, action)
    return ok({"task_id": task.id, "status": task.status}, message=f"任务已{action}")
