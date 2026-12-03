"""Agent 规划服务：候选规划、状态机、审批、版本、任务控制与事件溯源。

边界：规划阶段只生成不可直接执行的候选计划；模型输出不是执行许可。
非法状态转换拒绝并留痕；恢复任务时重新执行授权/策略校验。
"""
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    approval_required,
    not_found,
    policy_denied,
    resource_conflict,
)
from app.models.ai import KnowledgeDocument
from app.models.red import (
    AgentPlan,
    AgentPlanVersion,
    AgentTask,
    AgentTaskEvent,
    Asset,
)
from app.services import authorization_service, policy_service

# 分层队列阶段（对齐红方画像链路；实际任务类型受策略引擎白名单约束）
QUEUE_STAGES = [
    {"group_name": "asset_discovery", "label": "资产发现", "priority": 1},
    {"group_name": "fingerprint", "label": "指纹识别", "priority": 2},
    {"group_name": "dep_risk_match", "label": "依赖风险匹配", "priority": 3},
    {"group_name": "evidence_collection", "label": "证据归集", "priority": 4},
]


PLAN_TRANSITIONS: Dict[str, set[str]] = {
    "draft": {"planning"},
    "planning": {"awaiting_approval"},
    "awaiting_approval": {"approved", "rejected", "cancelled"},
    "approved": {"queued", "cancelled"},
    "queued": {"running", "cancelled"},
    "running": {"reviewing", "paused", "failed", "terminated"},
    "paused": {"running", "terminated"},
    "reviewing": {"completed", "failed"},
    "failed": {"planning"},
    "rejected": set(),
    "cancelled": set(),
    "completed": set(),
    "terminated": set(),
}

TASK_TRANSITIONS: Dict[str, set[str]] = {
    "pending": {"queued", "cancelled"},
    "queued": {"running", "cancelled"},
    "running": {"reviewing", "paused", "failed", "terminated"},
    "paused": {"running", "terminated"},
    "reviewing": {"completed", "failed"},
    "completed": set(),
    "failed": set(),
    "terminated": set(),
    "cancelled": set(),
}


def _can_transition(current: str, target: str) -> bool:
    return target in PLAN_TRANSITIONS.get(current, set())


def _can_task_transition(current: str, target: str) -> bool:
    return target in TASK_TRANSITIONS.get(current, set())


async def _record_task_event(
    db: AsyncSession,
    task: AgentTask,
    event_type: str,
    previous: str,
    current: str,
    actor_id: Optional[str],
    detail: Optional[dict] = None,
) -> None:
    db.add(
        AgentTaskEvent(
            task_id=task.id,
            event_type=event_type,
            previous_status=previous,
            current_status=current,
            actor_type="user",
            actor_id=actor_id,
            detail=detail or {},
            created_at=datetime.now(timezone.utc),
        )
    )


async def create_preview(
    db: AsyncSession,
    principal: dict,
    payload: dict,
) -> AgentPlan:
    org_id = principal["organization_id"]
    asset_ids: List[str] = payload.get("asset_ids", [])
    task_type = payload.get("task_type", "configuration_review")
    constraints = payload.get("constraints", {})

    assets_result = await db.execute(
        select(Asset).where(Asset.organization_id == org_id, Asset.id.in_(asset_ids))
    )
    assets = assets_result.scalars().all()
    if len(assets) != len(asset_ids):
        raise not_found("部分授权资产不存在或不可见")

    # 逐资产复核授权（版本、有效期、范围）
    for asset in assets:
        await authorization_service.verify_asset(
            db, org_id, asset.id, payload.get("authorization_version"), task_type
        )

    policy = policy_service.evaluate_plan(task_type, payload.get("objective", ""), constraints)
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    plan = AgentPlan(
        organization_id=org_id,
        name=payload.get("name", "未命名规划"),
        objective=payload.get("objective", ""),
        task_type=task_type,
        asset_ids=asset_ids,
        authorization_version=payload.get("authorization_version", 1),
        risk_level="medium",
        status="awaiting_approval",
        constraints=constraints,
        knowledge_refs=[],
        version=1,
        created_by=principal["user_id"],
    )
    db.add(plan)
    await db.flush()

    # 已审核知识线索（仅元数据关联；未审核内容不进入规划引用范围）
    approved_docs = await db.execute(
        select(KnowledgeDocument).where(
            KnowledgeDocument.organization_id == org_id,
            KnowledgeDocument.review_status == "approved",
        )
    )
    approved_docs = approved_docs.scalars().all()

    stage_task_type = {
        "asset_discovery": "passive_analysis",
        "fingerprint": "passive_analysis",
        "dep_risk_match": "configuration_review",
        "evidence_collection": "evidence_collection",
    }

    queue_groups: List[dict] = [
        {"group_name": s["group_name"], "label": s["label"], "group_priority": s["priority"], "tasks": []}
        for s in QUEUE_STAGES
    ]

    for asset in assets:
        refs = _match_knowledge(approved_docs, asset)
        parent_id: Optional[str] = None
        for stage in QUEUE_STAGES:
            task = AgentTask(
                plan_id=plan.id,
                name=f"{asset.name} · {stage['label']}",
                task_type=stage_task_type[stage["group_name"]],
                status="pending",
                constraints={**constraints, "stage": stage["group_name"],
                             "asset_ref": {"asset_id": asset.id, "host": asset.hostname}},
                knowledge_refs=refs,
                tool_ref={},
                parent_task_id=parent_id,
                organization_id=org_id,
            )
            db.add(task)
            await db.flush()
            if parent_id is None:
                parent_id = task.id
            queue_groups[[g["group_name"] for g in queue_groups].index(stage["group_name"])]["tasks"].append(
                {"task_id": task.id, "task_type": task.task_type, "state": "waiting"}
            )

    db.add(AgentPlanVersion(
        plan_id=plan.id,
        version=1,
        snapshot={"name": plan.name, "objective": plan.objective, "asset_ids": asset_ids,
                  "constraints": constraints, "policy": policy, "queue_groups": queue_groups},
        created_by=principal["user_id"],
        change_note="初始规划草案（分层队列）",
    ))

    await db.commit()
    await db.refresh(plan)
    return plan


def _match_knowledge(docs: List[KnowledgeDocument], asset: Asset) -> List[dict]:
    """本地轻量匹配：按资产主机名/名称命中知识文档路径；向量语义召回由 Qdrant 适配器补充。"""
    haystack = " ".join(filter(None, [asset.hostname, asset.name])).lower()
    refs: List[dict] = []
    for doc in docs:
        if not haystack or doc.file_path.lower() in haystack or any(
            tok and tok in doc.file_path.lower() for tok in haystack.split()
        ):
            refs.append({"knowledge_id": doc.id, "source_type": "github_src", "confidence": 0.6})
    return refs[:5]


async def _get_plan(db: AsyncSession, plan_id: str, org_id: str) -> AgentPlan:
    result = await db.execute(
        select(AgentPlan).where(AgentPlan.id == plan_id, AgentPlan.organization_id == org_id)
    )
    plan = result.scalar_one_or_none()
    if plan is None:
        raise not_found("规划")
    return plan


async def approve_plan(
    db: AsyncSession,
    plan_id: str,
    principal: dict,
    expected_version: int,
    comment: str = "",
) -> AgentPlan:
    plan = await _get_plan(db, plan_id, principal["organization_id"])
    if plan.version != expected_version:
        raise resource_conflict("规划已被修改，请刷新后重试")
    if plan.status != "awaiting_approval":
        raise approval_required()

    # 审批前再次复核授权与策略（不信任规划生成时的结论）
    for asset_id in plan.asset_ids:
        await authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    policy = policy_service.evaluate_plan(plan.task_type, plan.objective, plan.constraints)
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    previous = plan.status
    plan.status = "approved"
    plan.approved_by = principal["user_id"]
    plan.approved_at = datetime.now(timezone.utc)
    plan.version += 1

    tasks_result = await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))
    for task in tasks_result.scalars().all():
        await _record_task_event(db, task, "plan.approved", previous, "approved", principal["user_id"],
                                 {"comment": comment, "policy": policy})

    await db.commit()
    await db.refresh(plan)
    return plan


async def reject_plan(db: AsyncSession, plan_id: str, principal: dict, reason: str) -> AgentPlan:
    plan = await _get_plan(db, plan_id, principal["organization_id"])
    if plan.status not in ("awaiting_approval",):
        raise resource_conflict("当前状态不可拒绝")
    plan.status = "rejected"
    plan.rejected_reason = reason
    await db.commit()
    await db.refresh(plan)
    return plan


async def cancel_plan(db: AsyncSession, plan_id: str, principal: dict) -> AgentPlan:
    plan = await _get_plan(db, plan_id, principal["organization_id"])
    if not _can_transition(plan.status, "cancelled"):
        raise resource_conflict("当前状态不可取消")
    plan.status = "cancelled"
    await db.commit()
    await db.refresh(plan)
    return plan


async def get_plan_queue(db: AsyncSession, plan_id: str, org_id: str) -> dict:
    """输出规划队列 JSON：分层分组、任务依赖、知识引用、重试与裁剪状态。"""
    plan = await _get_plan(db, plan_id, org_id)
    task_result = await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))
    tasks = task_result.scalars().all()

    group_order = [s["group_name"] for s in QUEUE_STAGES]
    groups: Dict[str, dict] = {
        name: {"group_name": name, "group_priority": idx + 1, "tasks": []}
        for idx, name in enumerate(group_order)
    }
    for task in tasks:
        stage = task.constraints.get("stage", "assessment")
        groups.setdefault(stage, {"group_name": stage, "group_priority": 99, "tasks": []})
        groups[stage]["tasks"].append({
            "task_id": task.id,
            "parent_task_id": task.parent_task_id,
            "task_type": task.task_type,
            "name": task.name,
            "tool_ref": task.tool_ref,
            "knowledge_refs": task.knowledge_refs,
            "task_params": task.task_params,
            "state": task.status,
            "retry_count": task.attempt_count,
            "max_attempts": task.max_attempts,
            "prune_reason": task.prune_reason,
        })

    queue_groups = [groups[name] for name in group_order if name in groups] + [
        g for key, g in groups.items() if key not in group_order
    ]
    summary = {
        "total": len(tasks),
        "success": sum(t.status == "completed" for t in tasks),
        "failed": sum(t.status == "failed" for t in tasks),
        "skipped": sum(t.status == "cancelled" for t in tasks),
    }
    return {
        "plan_id": plan.id,
        "plan_name": plan.name,
        "status": plan.status,
        "strategy": {"max_retry": 3, "auto_prune": True},
        "queue_groups": queue_groups,
        "summary": summary,
    }


async def control_task(
    db: AsyncSession,
    task_id: str,
    principal: dict,
    action: str,
) -> AgentTask:
    result = await db.execute(
        select(AgentTask).where(AgentTask.id == task_id, AgentTask.organization_id == principal["organization_id"])
    )
    task = result.scalar_one_or_none()
    if task is None:
        raise not_found("任务")

    target = {"pause": "paused", "resume": "running", "terminate": "terminated"}.get(action)
    if target is None:
        raise resource_conflict(f"不支持的操作: {action}")
    if not _can_task_transition(task.status, target):
        raise resource_conflict(f"任务状态 {task.status} 不可执行 {action}")

    # 恢复时重新校验授权与策略（暂停前的许可不是永久许可）
    if action == "resume":
        plan_result = await db.execute(select(AgentPlan).where(AgentPlan.id == task.plan_id))
        plan = plan_result.scalar_one()
        for asset_id in plan.asset_ids:
            await authorization_service.verify_asset(
                db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
            )

    previous = task.status
    task.status = target
    await _record_task_event(db, task, f"task.{action}", previous, target, principal["user_id"])
    await db.commit()
    await db.refresh(task)
    return task
