"""Agent 引擎 API：规划预览、审批、启动、队列控制、版本与事件。"""
from typing import Optional

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.red import AgentPlan, AgentTask, AgentTaskEvent
from app.schemas.agent import ApproveRequest, PlanCreate, RejectRequest
from app.services import agent_runtime, agent_service

router = APIRouter(prefix="/agents", tags=["Agent 引擎"])
alias_router = APIRouter(prefix="/agent/plan", tags=["Agent 引擎（兼容别名）"])


def _plan_dict(p: AgentPlan) -> dict:
    return {
        "plan_id": p.id, "name": p.name, "objective": p.objective,
        "task_type": p.task_type, "asset_ids": p.asset_ids,
        "authorization_version": p.authorization_version, "risk_level": p.risk_level,
        "status": p.status, "version": p.version, "constraints": p.constraints,
        "strategy": p.strategy, "review_summary": p.review_summary,
        "created_at": p.created_at, "approved_at": p.approved_at,
        "started_at": p.started_at, "completed_at": p.completed_at,
        "idempotency_key": p.idempotency_key,
    }


@router.post("/plans", status_code=202)
async def create_plan(
    payload: PlanCreate,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    principal: dict = Depends(require_permission("red.plans.create")),
    db: AsyncSession = Depends(get_db),
):
    plan = await agent_service.create_preview(db, principal, payload.model_dump(), idempotency_key)
    return ok(_plan_dict(plan), code="ACCEPTED", message="规划草案已生成，待人工审批")


@router.get("/plans")
async def list_plans(
    status: Optional[str] = Query(default=None),
    principal: dict = Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AgentPlan).where(AgentPlan.organization_id == principal["organization_id"])
    if status:
        stmt = stmt.where(AgentPlan.status == status)
    result = await db.execute(stmt.order_by(AgentPlan.created_at.desc()).limit(200))
    return ok([_plan_dict(p) for p in result.scalars().all()])


@router.get("/plans/{plan_id}")
async def get_plan(plan_id: str, principal: dict = Depends(get_current_principal),
                   db: AsyncSession = Depends(get_db)):
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    tasks_result = await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))
    tasks = [{
        "task_id": t.id, "name": t.name, "task_type": t.task_type,
        "status": t.status, "version": t.version, "attempt_count": t.attempt_count,
        "last_error": t.last_error, "result_summary": t.result_summary,
    } for t in tasks_result.scalars().all()]
    return ok({**_plan_dict(plan), "tasks": tasks})


@router.get("/plans/{plan_id}/queue")
async def plan_queue(plan_id: str, principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    return ok(await agent_service.get_plan_queue(db, plan_id, principal["organization_id"]))


@router.get("/plans/{plan_id}/versions")
async def plan_versions(plan_id: str, principal: dict = Depends(get_current_principal),
                        db: AsyncSession = Depends(get_db)):
    return ok(await agent_service.list_versions(db, plan_id, principal["organization_id"]))


@router.get("/plans/{plan_id}/events")
async def plan_events(plan_id: str, principal: dict = Depends(get_current_principal),
                      db: AsyncSession = Depends(get_db)):
    return ok(await agent_service.list_events(db, plan_id, principal["organization_id"]))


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


@router.post("/plans/{plan_id}/start")
async def start_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                     db: AsyncSession = Depends(get_db)):
    plan = await agent_runtime.start_plan(db, plan_id, principal)
    return ok(_plan_dict(plan), message="规划已进入执行队列")


@router.post("/plans/{plan_id}/pause")
async def pause_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                     db: AsyncSession = Depends(get_db)):
    return ok(_plan_dict(await agent_runtime.pause_plan(db, plan_id, principal)), message="规划已暂停")


@router.post("/plans/{plan_id}/resume")
async def resume_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                      db: AsyncSession = Depends(get_db)):
    return ok(_plan_dict(await agent_runtime.resume_plan(db, plan_id, principal)), message="规划已恢复")


@router.post("/plans/{plan_id}/terminate")
async def terminate_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                         db: AsyncSession = Depends(get_db)):
    return ok(_plan_dict(await agent_runtime.terminate_plan(db, plan_id, principal)), message="规划已终止")


@router.post("/plans/{plan_id}/replan")
async def replan_plan(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                      db: AsyncSession = Depends(get_db)):
    return ok(await agent_runtime.replan(db, plan_id, principal), message="已重新规划")


@router.get("/tasks")
async def list_tasks(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AgentTask).where(AgentTask.organization_id == principal["organization_id"])
        .order_by(AgentTask.created_at.desc()).limit(500)
    )
    return ok([{
        "task_id": t.id, "plan_id": t.plan_id, "name": t.name,
        "task_type": t.task_type, "status": t.status, "attempt_count": t.attempt_count,
        "tool_ref": t.tool_ref, "result_summary": t.result_summary, "last_error": t.last_error,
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
        "tool_ref": task.tool_ref, "task_params": task.task_params,
        "knowledge_refs": task.knowledge_refs, "output": task.output,
        "evidence_ids": task.evidence_ids, "last_error": task.last_error,
        "events": [{
            "event_type": e.event_type, "previous_status": e.previous_status,
            "current_status": e.current_status, "actor_id": e.actor_id,
            "detail": e.detail, "created_at": e.created_at,
        } for e in events.scalars().all()],
    })


@router.post("/tasks/{task_id}/{action}")
async def control_task(task_id: str, action: str,
                       principal: dict = Depends(require_permission("red.plans.control")),
                       db: AsyncSession = Depends(get_db)):
    if action == "execute":
        result = await agent_runtime.execute_single_task(task_id, principal["organization_id"],
                                                         principal["user_id"])
        return ok(result, message="任务已执行")
    task = await agent_service.control_task(db, task_id, principal, action)
    return ok({"task_id": task.id, "status": task.status}, message=f"任务已{action}")


# ---------------- 兼容别名（对齐交付文档的 /api/agent/plan/*） ----------------

@alias_router.post("/generate", status_code=202)
async def alias_generate(
    payload: PlanCreate,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    principal: dict = Depends(require_permission("red.plans.create")),
    db: AsyncSession = Depends(get_db),
):
    plan = await agent_service.create_preview(db, principal, payload.model_dump(), idempotency_key)
    return ok({"plan_id": plan.id, **await agent_service.get_plan_queue(db, plan.id, principal["organization_id"])},
              code="ACCEPTED", message="规划预览已生成（未执行任何探测）")


@alias_router.post("/{plan_id}/start")
async def alias_start(plan_id: str, principal: dict = Depends(require_permission("red.plans.control")),
                      db: AsyncSession = Depends(get_db)):
    return ok(_plan_dict(await agent_runtime.start_plan(db, plan_id, principal)), message="规划已启动")


@alias_router.post("/{plan_id}/control")
async def alias_control(plan_id: str, payload: dict,
                        principal: dict = Depends(require_permission("red.plans.control")),
                        db: AsyncSession = Depends(get_db)):
    action = payload.get("action", "")
    if action == "pause":
        plan = await agent_runtime.pause_plan(db, plan_id, principal)
    elif action == "resume":
        plan = await agent_runtime.resume_plan(db, plan_id, principal)
    elif action == "terminate":
        plan = await agent_runtime.terminate_plan(db, plan_id, principal)
    elif action == "replan":
        return ok(await agent_runtime.replan(db, plan_id, principal), message="已重新规划")
    else:
        return ok({"error": f"不支持的控制动作: {action}"}, code="VALIDATION_ERROR")
    return ok(_plan_dict(plan), message=f"规划已{action}")


@alias_router.get("/{plan_id}")
async def alias_get(plan_id: str, principal: dict = Depends(get_current_principal),
                    db: AsyncSession = Depends(get_db)):
    return ok(await agent_service.get_plan_queue(db, plan_id, principal["organization_id"]))
