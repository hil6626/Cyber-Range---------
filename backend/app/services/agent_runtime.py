"""Agent 运行时：持久规划队列、任务租约、依赖调度、真实工具执行、反馈回填与复盘。

规划入口写入 `plan_execution_queue`，由数据库租约 + `FOR UPDATE SKIP LOCKED`
领取；进程重启后过期租约可被其他 worker 重新领取。任务状态权威仍在数据库。
"""
from __future__ import annotations

import asyncio
import os
import socket
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import func, select, text, update

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import approval_required, policy_denied, resource_conflict
from app.models.ai import KnowledgeCandidate
from app.models.blue import RiskRecord
from app.models.red import (
    AgentPlan,
    AgentReplayRecord,
    AgentTask,
    AgentTaskDependency,
    Asset,
    AssetProfile,
    AssetService,
    PlanExecutionQueue,
)
from app.services import (
    agent_service,
    authorization_service,
    event_bus,
    evidence_service,
    notification_service,
    policy_service,
    profile_service,
    risk_service,
    runtime_config,
    tool_executor,
)

_plan_locks: Dict[str, asyncio.Lock] = {}
_target_semaphores: Dict[str, asyncio.Semaphore] = {}
# 同进程内串行化“结果落库”段：工具执行并行，画像/风险写入避免重复键与 SQLite 写竞争
_finalize_lock = asyncio.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _lock(plan_id: str) -> asyncio.Lock:
    if plan_id not in _plan_locks:
        _plan_locks[plan_id] = asyncio.Lock()
    return _plan_locks[plan_id]


def worker_identity() -> str:
    configured = settings.execution_worker_id.strip()
    if configured:
        return configured
    return f"{socket.gethostname()}:{os.getpid()}:{id(_plan_locks)}"


async def enqueue_plan(db, plan_id: str, organization_id: str, reason: str = "") -> PlanExecutionQueue:
    """写入/重置规划级队列行；不创建进程内 task，由持久 worker 领取。"""
    now = _now()
    row = (await db.execute(
        select(PlanExecutionQueue).where(PlanExecutionQueue.plan_id == plan_id,
                                         PlanExecutionQueue.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        row = PlanExecutionQueue(
            organization_id=organization_id, plan_id=plan_id, status="queued",
            attempt_count=0, available_at=now, payload={"reason": reason},
            created_at=now, updated_at=now,
        )
        db.add(row)
    else:
        row.status = "queued"
        row.lease_owner = None
        row.lease_expires_at = None
        row.heartbeat_at = None
        row.available_at = now
        row.last_error = ""
        row.payload = {**(row.payload or {}), "reason": reason}
        row.updated_at = now
    await db.flush()
    return row


async def cancel_queue_entry(db, plan_id: str, organization_id: str,
                             status: str = "cancelled") -> None:
    row = (await db.execute(
        select(PlanExecutionQueue).where(PlanExecutionQueue.plan_id == plan_id,
                                         PlanExecutionQueue.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is not None and row.status in ("queued", "leased"):
        row.status = status
        row.lease_owner = None
        row.lease_expires_at = None
        row.updated_at = _now()


async def claim_next_plan(db, worker_id: str) -> Optional[PlanExecutionQueue]:
    """数据库级领取：全局活跃租约上限 + SKIP LOCKED，避免多 worker 重复执行。"""
    now = _now()
    if settings.database_url.startswith("postgresql"):
        # 串行化“计数 + 领取”临界区，避免两个 worker 同时看到未满额而超额领取
        await db.execute(text("SELECT pg_advisory_xact_lock(978231)"))
    active = await db.scalar(
        select(func.count()).select_from(PlanExecutionQueue)
        .where(PlanExecutionQueue.status == "leased",
               PlanExecutionQueue.lease_expires_at != None,  # noqa: E711
               PlanExecutionQueue.lease_expires_at > now)
    ) or 0
    if active >= max(1, settings.max_active_plans):
        return None
    stmt = select(PlanExecutionQueue).where(
        ((PlanExecutionQueue.status == "queued") &
         ((PlanExecutionQueue.available_at == None) | (PlanExecutionQueue.available_at <= now))) |  # noqa: E711
        ((PlanExecutionQueue.status == "leased") &
         (PlanExecutionQueue.lease_expires_at != None) &  # noqa: E711
         (PlanExecutionQueue.lease_expires_at < now))
    ).order_by(PlanExecutionQueue.available_at, PlanExecutionQueue.created_at).limit(1)
    if settings.database_url.startswith("postgresql"):
        stmt = stmt.with_for_update(skip_locked=True)
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        return None
    row.status = "leased"
    row.lease_owner = worker_id
    row.lease_expires_at = now + timedelta(seconds=settings.plan_queue_lease_seconds)
    row.heartbeat_at = now
    row.available_at = None
    row.attempt_count = (row.attempt_count or 0) + 1
    row.updated_at = now
    await db.commit()
    return row


async def recover_stale_executions() -> dict:
    """启动恢复：过期租约重新排队；状态为 queued/running 但缺队列行的规划补建。"""
    requeued = 0
    rebuilt = 0
    async with AsyncSessionLocal() as db:
        now = _now()
        stale = (await db.execute(
            select(PlanExecutionQueue).where(
                PlanExecutionQueue.status == "leased",
                ((PlanExecutionQueue.lease_expires_at == None) |  # noqa: E711
                 (PlanExecutionQueue.lease_expires_at < now)),
            )
        )).scalars().all()
        for row in stale:
            row.status = "queued"
            row.lease_owner = None
            row.lease_expires_at = None
            row.available_at = now
            row.last_error = "lease_expired_recovered"
            row.updated_at = now
            requeued += 1
        plans = (await db.execute(
            select(AgentPlan).where(AgentPlan.status.in_(["queued", "running"]))
        )).scalars().all()
        queue_plan_ids = set((await db.execute(
            select(PlanExecutionQueue.plan_id)
        )).scalars().all())
        for plan in plans:
            if plan.id in queue_plan_ids:
                continue
            await enqueue_plan(db, plan.id, plan.organization_id, "startup_recovery")
            rebuilt += 1
        await db.commit()
    return {"requeued": requeued, "rebuilt": rebuilt}


async def _plan_heartbeat(queue_id: str, worker_id: str) -> None:
    interval = max(5, settings.plan_queue_heartbeat_seconds)
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await db.execute(
                    update(PlanExecutionQueue)
                    .where(PlanExecutionQueue.id == queue_id,
                           PlanExecutionQueue.lease_owner == worker_id)
                    .values(heartbeat_at=_now(),
                            lease_expires_at=_now() + timedelta(seconds=settings.plan_queue_lease_seconds))
                )
                await db.commit()
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(interval)


async def _run_queue_entry(row: PlanExecutionQueue, worker_id: str) -> None:
    heartbeat = asyncio.create_task(_plan_heartbeat(row.id, worker_id))
    try:
        result = await run_plan(row.plan_id, row.organization_id, worker_id)
        async with AsyncSessionLocal() as db:
            plan = (await db.execute(
                select(AgentPlan).where(AgentPlan.id == row.plan_id,
                                        AgentPlan.organization_id == row.organization_id)
            )).scalar_one_or_none()
            queue_row = (await db.execute(
                select(PlanExecutionQueue).where(PlanExecutionQueue.id == row.id)
            )).scalar_one_or_none()
            if queue_row is None:
                return
            status = plan.status if plan else "failed"
            queue_row.heartbeat_at = _now()
            queue_row.updated_at = _now()
            if status == "paused":
                queue_row.status = "paused"
                queue_row.lease_owner = None
                queue_row.lease_expires_at = None
            elif status in ("completed", "terminated", "cancelled", "rejected", "failed"):
                queue_row.status = "completed"
                queue_row.lease_owner = None
                queue_row.lease_expires_at = None
            else:
                # 调度器达到单轮迭代上限但规划未结束：放回队列，下一轮继续
                queue_row.status = "queued"
                queue_row.lease_owner = None
                queue_row.lease_expires_at = None
                queue_row.available_at = _now() + timedelta(seconds=5)
            await db.commit()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        async with AsyncSessionLocal() as db:
            queue_row = (await db.execute(
                select(PlanExecutionQueue).where(PlanExecutionQueue.id == row.id)
            )).scalar_one_or_none()
            if queue_row is not None:
                queue_row.status = ("queued" if (queue_row.attempt_count or 0) < 5 else "failed")
                queue_row.lease_owner = None
                queue_row.lease_expires_at = None
                queue_row.available_at = _now() + timedelta(seconds=min(300, 10 * (queue_row.attempt_count or 1)))
                queue_row.last_error = f"{exc.__class__.__name__}: {str(exc)[:400]}"
                queue_row.updated_at = _now()
                await db.commit()
            event_bus.bus.publish_plan(row.plan_id, "plan.worker_error",
                                       {"error": exc.__class__.__name__})
    finally:
        heartbeat.cancel()
        await asyncio.gather(heartbeat, return_exceptions=True)


async def execution_worker_loop(stop_event: Optional[asyncio.Event] = None) -> None:
    """常驻 worker：可多进程部署；每个规划通过数据库租约保证只被一个 worker 执行。"""
    worker_id = worker_identity()
    active: Dict[str, asyncio.Task] = {}
    while True:
        if stop_event is not None and stop_event.is_set():
            break
        for plan_id, handle in list(active.items()):
            if handle.done():
                active.pop(plan_id, None)
        while len(active) < max(1, settings.max_active_plans):
            async with AsyncSessionLocal() as db:
                try:
                    row = await claim_next_plan(db, worker_id)
                except Exception:  # noqa: BLE001
                    row = None
            if row is None:
                break
            active[row.plan_id] = asyncio.create_task(_run_queue_entry(row, worker_id))
        try:
            if active:
                await asyncio.wait(list(active.values()),
                                   timeout=settings.execution_poll_seconds,
                                   return_when=asyncio.FIRST_COMPLETED)
            else:
                await asyncio.sleep(min(1.0, settings.execution_poll_seconds))
        except asyncio.CancelledError:
            raise
    for handle in active.values():
        handle.cancel()
    await asyncio.gather(*active.values(), return_exceptions=True)


async def start_plan(db, plan_id: str, principal: dict, schedule: bool = True) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status == "awaiting_approval":
        raise approval_required()
    if plan.status not in ("approved", "queued", "failed"):
        raise resource_conflict(f"规划状态 {plan.status} 不可启动")

    runtime = await runtime_config.get_all(db, plan.organization_id)
    if not runtime.get("automation_enabled", False):
        raise policy_denied("全局自动执行总开关已关闭")
    if not runtime.get("planner_enabled", True):
        raise policy_denied("Agent 规划引擎开关已关闭")

    for asset_id in plan.asset_ids:
        await authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    policy = policy_service.evaluate_plan(
        plan.task_type, plan.objective, plan.constraints,
        stage="execute", approved=True, context={"asset_count": len(plan.asset_ids)},
    )
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    plan.status = "queued"
    plan.started_at = _now()
    tasks = (await db.execute(
        select(AgentTask).where(AgentTask.plan_id == plan.id, AgentTask.status == "pending")
    )).scalars().all()
    for task in tasks:
        previous = task.status
        task.status = "queued"
        await agent_service._record_task_event(db, task, "task.queued", previous, "queued",
                                               principal["user_id"])
    if schedule:
        await enqueue_plan(db, plan.id, plan.organization_id, "start_plan")
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.queued", {"status": plan.status})
    await notification_service.notify(db, plan.organization_id, "plan",
                                      f"规划已进入执行队列：{plan.name}", commit=True)
    return plan


async def pause_plan(db, plan_id: str, principal: dict) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status != "running":
        raise resource_conflict("仅运行中的规划可暂停")
    plan.status = "paused"
    await cancel_queue_entry(db, plan.id, plan.organization_id, status="paused")
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.paused", {"status": plan.status})
    return plan


async def resume_plan(db, plan_id: str, principal: dict, schedule: bool = True) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status != "paused":
        raise resource_conflict("仅已暂停的规划可恢复")
    for asset_id in plan.asset_ids:
        await authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    plan.status = "running"
    if schedule:
        await enqueue_plan(db, plan.id, plan.organization_id, "resume_plan")
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.resumed", {"status": plan.status})
    return plan


async def terminate_plan(db, plan_id: str, principal: dict) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status in ("completed", "cancelled", "rejected"):
        raise resource_conflict("当前状态不可终止")
    plan.status = "terminated"
    await db.execute(
        update(AgentTask).where(AgentTask.plan_id == plan.id,
                                AgentTask.status.in_(["pending", "queued", "running"]))
        .values(status="terminated")
    )
    await cancel_queue_entry(db, plan.id, plan.organization_id, status="cancelled")
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.terminated", {"status": plan.status})
    return plan


async def _adaptive_replan_tasks(db, plan: AgentPlan, tasks: List[AgentTask],
                                 actor_id: Optional[str]) -> int:
    """根据失败反馈生成新的核验分支，而不是只把原任务重置为 pending。

    仅生成非侵入式“根因核验/知识复核”分析任务；授权、策略、越界类失败不自动续跑。
    """
    existing = {t.dedupe_key for t in tasks if t.dedupe_key}
    created = 0
    for failed in tasks:
        if failed.status not in ("failed", "cancelled", "skipped", "terminated"):
            continue
        error = f"{failed.last_error} {failed.prune_reason}".upper()
        if any(token in error for token in ("POLICY", "AUTHORIZATION", "SCOPE", "EGRESS",
                                            "DENIED", "REVOKED")):
            continue
        if created >= 5:
            break
        dedupe = f"adaptive:{plan.id}:{failed.id}"
        if dedupe in existing:
            continue
        asset_ref = (failed.constraints or {}).get("asset_ref", {})
        task = AgentTask(
            plan_id=plan.id, name=f"自适应根因核验 · {failed.name}"[:160],
            task_type="configuration_review", status="pending",
            constraints={**(failed.constraints or {}), "stage": "adaptive_root_cause",
                         "adaptive_parent_task_id": failed.id,
                         "asset_ref": asset_ref, "non_destructive": True},
            task_params={}, knowledge_refs=(plan.knowledge_refs or [])[:6],
            tool_ref={}, parent_task_id=None, organization_id=plan.organization_id,
            max_attempts=2, dedupe_key=dedupe,
        )
        db.add(task)
        await db.flush()
        existing.add(dedupe)
        created += 1
        await agent_service._record_task_event(db, task, "task.adaptive_branch", "", "pending",
                                               actor_id, {"source_task_id": failed.id,
                                                          "reason": "failure_feedback"})
    return created


async def replan(db, plan_id: str, principal: dict, schedule: bool = True) -> dict:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status not in ("failed", "paused", "running", "reviewing", "completed"):
        raise resource_conflict("当前状态不可重新规划")
    runtime = await runtime_config.get_all(db, plan.organization_id)
    if not runtime.get("planner_enabled", True):
        raise policy_denied("Agent 规划引擎开关已关闭")
    for asset_id in plan.asset_ids:
        await authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )

    tasks = (await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))).scalars().all()
    adaptive = await _adaptive_replan_tasks(db, plan, tasks, principal["user_id"])
    reopened = 0
    for task in tasks:
        if task.status in ("failed", "cancelled", "skipped", "terminated"):
            task.status = "pending"
            task.attempt_count = 0
            task.prune_reason = ""
            task.last_error = ""
            reopened += 1
    await agent_service.add_version(db, plan, f"反馈驱动重规划：新增 {adaptive} 个核验分支、重开 {reopened} 个任务",
                                    principal["user_id"],
                                    {"reopened_task_ids": [t.id for t in tasks if t.status == "pending"],
                                     "adaptive_branches": adaptive})
    if plan.status != "approved":
        plan.status = "queued"
    plan.started_at = plan.started_at or _now()
    if schedule:
        await enqueue_plan(db, plan.id, plan.organization_id, "replan")
    await db.commit()
    event_bus.bus.publish_plan(plan.id, "plan.replanned",
                               {"reopened": reopened, "adaptive_branches": adaptive,
                                "version": plan.version})
    return {"plan_id": plan.id, "reopened": reopened, "adaptive_branches": adaptive,
            "version": plan.version, "status": plan.status}


async def _deps_done(db, task: AgentTask) -> tuple[bool, bool]:
    """返回 (依赖是否全部成功, 是否存在失败/终止依赖)。"""
    dep_ids = set()
    if task.parent_task_id:
        dep_ids.add(task.parent_task_id)
    rows = (await db.execute(
        select(AgentTaskDependency).where(AgentTaskDependency.task_id == task.id)
    )).scalars().all()
    dep_ids |= {r.depends_on_task_id for r in rows}
    if not dep_ids:
        return True, False
    deps = (await db.execute(select(AgentTask).where(AgentTask.id.in_(list(dep_ids))))).scalars().all()
    all_ok = all(d.status in ("completed", "skipped") for d in deps)
    any_bad = any(d.status in ("failed", "cancelled", "terminated") for d in deps)
    return all_ok, any_bad


async def _claim_next(db, plan_id: str, lease_owner: str) -> Optional[AgentTask]:
    now = _now()
    stmt = (
        select(AgentTask)
        .where(AgentTask.plan_id == plan_id,
               ((AgentTask.status == "queued") |
                ((AgentTask.status == "running") & (AgentTask.lease_expires_at != None) &  # noqa: E711
                 (AgentTask.lease_expires_at < now))))
        .order_by(AgentTask.created_at)
        .limit(10)
    )
    if settings.database_url.startswith("postgresql"):
        stmt = stmt.with_for_update(skip_locked=True)
    candidates = (await db.execute(stmt)).scalars().all()
    for task in candidates:
        all_ok, any_bad = await _deps_done(db, task)
        if any_bad:
            task.status = "skipped"
            task.prune_reason = "依赖任务失败或终止，自动裁剪"
            await agent_service._record_task_event(db, task, "task.skipped", "queued", "skipped",
                                                   None, {"reason": task.prune_reason}, "system")
            await db.commit()
            continue
        if not all_ok:
            continue
        previous = task.status
        task.status = "running"
        task.lease_owner = lease_owner
        task.lease_expires_at = now + timedelta(seconds=settings.task_lease_seconds)
        task.heartbeat_at = now
        task.started_at = task.started_at or now
        task.attempt_count += 1
        await agent_service._record_task_event(db, task, "task.claimed", previous, "running",
                                               None, {"lease_owner": lease_owner, "attempt": task.attempt_count},
                                               "system")
        await db.commit()
        return task
    return None


async def _heartbeat(db, task_id: str) -> None:
    await db.execute(
        update(AgentTask).where(AgentTask.id == task_id).values(
            heartbeat_at=_now(),
            lease_expires_at=_now() + timedelta(seconds=settings.task_lease_seconds),
        )
    )
    await db.commit()


async def _analysis_task(db, task: AgentTask, plan: AgentPlan) -> dict:
    refs = task.knowledge_refs or []
    usable = [r for r in refs if float(r.get("confidence", 0)) >= settings.manual_review_confidence]
    if task.constraints.get("stage") == "evidence_collection":
        siblings = (await db.execute(
            select(AgentTask).where(AgentTask.plan_id == plan.id, AgentTask.id != task.id)
        )).scalars().all()
        evidence_ids = [eid for s in siblings for eid in (s.evidence_ids or [])]
        content = {
            "plan_id": plan.id,
            "asset_ids": plan.asset_ids,
            "evidence_ids": evidence_ids,
            "note": "证据归集任务：汇总同规划内已归档证据引用，不复制原始敏感内容",
        }
        evidence = await evidence_service.create_record(
            db, {"organization_id": plan.organization_id, "user_id": plan.created_by or "system"},
            {"source_type": "evidence_collection", "source_id": plan.id,
             "asset_id": task.constraints.get("asset_ref", {}).get("asset_id"),
             "evidence_type": "json", "title": f"规划 {plan.name} 证据归集"},
            content=str(content).encode("utf-8"),
            file_name=f"plan_{plan.id}_evidence.json", mime_type="application/json",
        )
        return {"status": "success", "summary": f"归集 {len(evidence_ids)} 条证据引用",
                "structured_result": content, "evidence_id": evidence.id}

    assessment = {
        "matched_knowledge": [{"file_path": r.get("file_path"), "confidence": r.get("confidence"),
                               "matched_by": r.get("matched_by"), "advisory_only": r.get("advisory_only")}
                              for r in refs],
        "high_confidence_count": sum(1 for r in refs if float(r.get("confidence", 0)) >= 0.7),
        "conclusion": ("存在高置信知识线索，建议人工复核版本与配置" if any(
            float(r.get("confidence", 0)) >= 0.7 for r in refs)
            else "无高置信线索，当前仅依据资产指纹进行基线核查"),
        "boundary": "仅输出分析结论，不生成利用代码或绕过方法",
    }
    evidence = await evidence_service.create_record(
        db, {"organization_id": plan.organization_id, "user_id": plan.created_by or "system"},
        {"source_type": "knowledge_match", "source_id": task.id,
         "asset_id": task.constraints.get("asset_ref", {}).get("asset_id"),
         "evidence_type": "json", "title": f"{task.name} 知识匹配结论"},
        content=__import__("json").dumps(assessment, ensure_ascii=False, indent=2).encode("utf-8"),
        file_name=f"task_{task.id}_assessment.json", mime_type="application/json",
    )
    return {"status": "success", "summary": assessment["conclusion"],
            "structured_result": assessment, "evidence_id": evidence.id}


async def _record_discovery(db, task: AgentTask, plan: AgentPlan, result: dict) -> None:
    structured = result.get("structured_result") or {}
    asset_id = task.constraints.get("asset_ref", {}).get("asset_id")
    if not asset_id:
        return
    if not structured:
        return
    if "open_ports" in structured:
        for item in structured.get("results", []):
            if item.get("state") != "open":
                continue
            exists = (await db.execute(
                select(AssetService).where(AssetService.asset_id == asset_id,
                                           AssetService.port == item["port"])
            )).scalar_one_or_none()
            if exists:
                exists.status = "open"
            else:
                db.add(AssetService(organization_id=plan.organization_id, asset_id=asset_id,
                                    port=item["port"], protocol="tcp", service_name="",
                                    version="", status="open"))

    findings = structured.get("findings") or []
    evidence_ids = [result["evidence_id"]] if result.get("evidence_id") else []
    created_risk_items = []
    for finding in findings:
        if finding.get("severity") not in ("info", "low", "medium", "high", "critical"):
            continue
        title = f"{finding.get('detail', finding.get('category'))}（{task.name}）"[:200]
        duplicate = (await db.execute(
            select(RiskRecord).where(RiskRecord.organization_id == plan.organization_id,
                                     RiskRecord.title == title,
                                     RiskRecord.status.in_(["open", "acknowledged", "in_remediation"]))
        )).scalar_one_or_none()
        if duplicate:
            continue
        risk = await risk_service.project_risk(
            db,
            {"organization_id": plan.organization_id, "user_id": plan.created_by or "system"},
            {"title": title, "severity": finding.get("severity", "medium"),
             "category": finding.get("category", "configuration"), "asset_id": asset_id,
             "description": finding.get("detail", ""), "evidence_ids": evidence_ids,
             "source": "approved_assessment"},
        )
        created_risk_items.append({"risk": risk, "finding": finding})

    # 画像草稿：发现 / 依据 / 验证 / 结论（仅本次确有发现/探测结果时更新）
    if not findings and not structured.get("status_code") and "open_ports" not in structured:
        return
    profile = (await db.execute(
        select(AssetProfile).where(AssetProfile.asset_id == asset_id,
                                   AssetProfile.organization_id == plan.organization_id)
    )).scalar_one_or_none()
    snapshot = dict(profile.snapshot) if profile else {}
    asset_ref = task.constraints.get("asset_ref", {}) or {}
    snapshot["plan_id"] = plan.id
    snapshot.setdefault("basic_info", {"asset_id": asset_id})
    snapshot["basic_info"].update({
        "asset_id": asset_id,
        "host": asset_ref.get("host", snapshot["basic_info"].get("host", "")),
        "port": asset_ref.get("port", snapshot["basic_info"].get("port")) or 0,
        "protocol": asset_ref.get("protocol", snapshot["basic_info"].get("protocol", "http")),
        "service_name": snapshot["basic_info"].get("service_name", "http"),
    })
    snapshot.setdefault("discovery_list", [])
    snapshot.setdefault("dependency_list", [])
    snapshot.setdefault("risk_list", [])
    snapshot.setdefault("sandbox_records", [])
    snapshot.setdefault("attempt_history", [])
    snapshot.setdefault("review_summary", "")
    if structured.get("url"):
        parsed = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(structured["url"])
        snapshot["basic_info"].update({
            "host": parsed.hostname or "", "port": parsed.port or 0,
            "protocol": parsed.scheme or "http", "service_name": "http",
        })
    seen = {(d.get("path"), d.get("evidence")) for d in snapshot["discovery_list"]}
    for finding in findings:
        item = {
            "path": structured.get("url", ""), "method": "HTTP",
            "status_code": structured.get("status_code"), "evidence": finding.get("detail"),
        }
        if (item["path"], item["evidence"]) not in seen:
            snapshot["discovery_list"].append(item)
            seen.add((item["path"], item["evidence"]))
    existing_risk_ids = {r.get("risk_id") for r in snapshot["risk_list"]}
    task_knowledge = task.knowledge_refs or []
    for item in created_risk_items:
        risk = item["risk"]
        finding = item["finding"]
        if risk.id in existing_risk_ids:
            continue
        source = task_knowledge[0] if task_knowledge else {}
        snapshot["risk_list"].append({
            "risk_id": risk.id,
            "cve_id": finding.get("cve_id", ""),
            "risk_type": finding.get("category", "configuration"),
            "severity": finding.get("severity", "info"),
            "source_knowledge": {
                "knowledge_id": source.get("knowledge_id", ""),
                "source_type": source.get("source_type", "tool"),
                "source_snippet": (source.get("snippet") or "")[:500],
                "template_ref": task.tool_ref.get("template_id", ""),
            },
            "verify_action": {
                "tool_key": task.tool_ref.get("tool_key", ""),
                "payload": __import__("json").dumps(task.params or {}, ensure_ascii=False)[:800],
                "request_log": structured.get("url", ""),
                "pcap_ref": "",
            },
            "verify_result": "success",
            "conclusion": f"{finding.get('detail', '')}；证据 {', '.join(evidence_ids)}",
            "attack_link_id": "",
        })
        existing_risk_ids.add(risk.id)
    snapshot["review_summary"] = (
        f"累计 {len(snapshot['discovery_list'])} 项发现，{len(snapshot['risk_list'])} 项风险入蓝方；"
        f"最近一次检查由 {task.name} 完成"
    )
    await profile_service.upsert_profile(
        db, {"organization_id": plan.organization_id, "user_id": plan.created_by or "system"},
        {"asset_id": asset_id, "snapshot": snapshot,
         "risk_summary": snapshot["review_summary"],
         "verification_status": "verified" if structured.get("status_code") else "unverified",
         "source": "agent_runtime"},
    )


async def _finish_task_success(db, task: AgentTask, plan: AgentPlan, result: dict,
                               actor_id: Optional[str]) -> None:
    previous = task.status
    task.status = "completed"
    task.result_summary = result.get("summary", "")[:2000]
    task.output = {"status": result.get("status"), "error_code": result.get("error_code"),
                   "duration_ms": result.get("duration_ms"),
                   "structured_result": result.get("structured_result", {})}
    task.evidence_ids = [result["evidence_id"]] if result.get("evidence_id") else []
    task.finished_at = _now()
    task.lease_owner = None
    task.lease_expires_at = None
    await agent_service._record_task_event(db, task, "task.completed", previous, "completed",
                                           actor_id, {"summary": task.result_summary})
    await _record_discovery(db, task, plan, result)
    await db.commit()
    event_bus.bus.publish_plan(plan.id, "task.completed", {
        "task_id": task.id, "name": task.name, "status": task.status,
        "summary": task.result_summary, "evidence_ids": task.evidence_ids,
    })


async def _prune_descendants(db, plan_id: str, parent_id: str, reason: str) -> int:
    children = (await db.execute(
        select(AgentTask).where(AgentTask.plan_id == plan_id, AgentTask.parent_task_id == parent_id)
    )).scalars().all()
    count = 0
    for child in children:
        if child.status in ("pending", "queued"):
            child.status = "skipped"
            child.prune_reason = reason
            await agent_service._record_task_event(db, child, "task.pruned", "queued", "skipped",
                                                   None, {"reason": reason}, "system")
            count += 1
        count += await _prune_descendants(db, plan_id, child.id, reason)
    return count


async def _finish_task_failure(db, task: AgentTask, plan: AgentPlan, error: str,
                               actor_id: Optional[str]) -> None:
    runtime = await runtime_config.get_all(db, plan.organization_id)
    previous = task.status
    task.last_error = error[:2000]
    can_retry = (runtime.get("auto_retry_enabled", True)
                 and task.attempt_count < task.max_attempts
                 and task.status != "terminated")
    if can_retry:
        task.status = "queued"
        task.lease_owner = None
        task.lease_expires_at = None
        await agent_service._record_task_event(db, task, "task.retry", previous, "queued",
                                               actor_id, {"error": task.last_error,
                                                          "attempt": task.attempt_count})
        event_bus.bus.publish_plan(plan.id, "task.retry", {
            "task_id": task.id, "attempt": task.attempt_count, "error": task.last_error,
        })
    else:
        task.status = "failed"
        task.finished_at = _now()
        task.lease_owner = None
        task.lease_expires_at = None
        await agent_service._record_task_event(db, task, "task.failed", previous, "failed",
                                               actor_id, {"error": task.last_error})
        pruned = await _prune_descendants(db, plan.id, task.id, "上游任务重试耗尽，路径失效")
        event_bus.bus.publish_plan(plan.id, "task.failed", {
            "task_id": task.id, "error": task.last_error, "pruned": pruned,
        })
    await db.commit()


async def _finalize_if_done(db, plan: AgentPlan) -> bool:
    tasks = (await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))).scalars().all()
    if any(t.status in ("pending", "queued", "running") for t in tasks):
        return False
    if plan.status in ("completed", "terminated", "cancelled"):
        return True

    previous = plan.status
    plan.status = "reviewing"
    await db.commit()

    success = [t for t in tasks if t.status == "completed"]
    failed = [t for t in tasks if t.status == "failed"]
    skipped = [t for t in tasks if t.status in ("skipped", "cancelled")]
    started_at = plan.started_at
    if started_at is not None and started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    summary = {
        "total": len(tasks), "success": len(success), "failed": len(failed),
        "skipped": len(skipped),
        "retries": sum(max(0, t.attempt_count - 1) for t in tasks),
        "evidence_ids": [eid for t in tasks for eid in (t.evidence_ids or [])],
        "failed_tasks": [{"task_id": t.id, "name": t.name, "error": t.last_error} for t in failed],
        "skipped_tasks": [{"task_id": t.id, "name": t.name, "reason": t.prune_reason} for t in skipped],
        "duration_seconds": round(((_now() - started_at).total_seconds()
                                   if started_at else 0), 1),
    }
    lessons = ("本次规划全部任务成功；建议保留知识依据中的高置信条目进入经验库。"
               if not failed else
               f"本次规划有 {len(failed)} 个任务失败，建议核对目标可达性、授权范围与工具可用性；"
               f"失败路径已裁剪 {len(skipped)} 个下游任务。")
    replay = AgentReplayRecord(
        organization_id=plan.organization_id, plan_id=plan.id, summary=summary,
        lessons=lessons, created_at=_now(),
    )
    db.add(replay)
    await db.flush()

    candidate = KnowledgeCandidate(
        organization_id=plan.organization_id, source_document_id=None,
        title=f"规划复盘经验：{plan.name}"[:200],
        content=lessons, status="pending",
    )
    db.add(candidate)
    await db.flush()
    replay.candidate_knowledge_id = candidate.id

    plan.review_summary = summary
    plan.status = "completed"
    plan.completed_at = _now()
    await agent_service.add_version(db, plan, "执行完成复盘", None, {"review_summary": summary})
    await db.commit()
    event_bus.bus.publish_plan(plan.id, "plan.completed", {"status": "completed", "summary": summary})
    await notification_service.notify(db, plan.organization_id, "plan",
                                      f"规划执行完成：{plan.name}",
                                      f"成功 {len(success)} / 失败 {len(failed)} / 裁剪 {len(skipped)}")
    return True


async def execute_task(db, task: AgentTask, plan: AgentPlan, worker_id: str) -> dict:
    tool_key = (task.tool_ref or {}).get("tool_key")
    if tool_key:
        asset_ref = task.constraints.get("asset_ref", {})
        target = {"asset_id": asset_ref.get("asset_id"), "host": asset_ref.get("host"),
                  "port": task.task_params.get("port") or 443,
                  "protocol": "https" if (task.task_params.get("port") in (443, 8443)) else "http"}
        principal = {"organization_id": plan.organization_id,
                     "user_id": plan.created_by or "system",
                     "permissions": ["*"]}
        return await tool_executor.execute(db, principal, tool_key, target,
                                           params=task.task_params, task_id=task.id,
                                           plan_id=plan.id, task_type=plan.task_type)
    return await _analysis_task(db, task, plan)


async def run_plan(plan_id: str, organization_id: str, worker_id: Optional[str] = None) -> dict:
    """并发调度入口。

    - 全局并发：`plan.strategy.max_concurrent`，缺省取运行时 `max_global_concurrency`
    - 单目标并发：运行时 `max_target_concurrency`，按任务目标 host 限制
    - 依赖：只有依赖全部成功才可被领取；上游失败由 `_deps_done`/`_prune_descendants` 裁剪
    - 每个任务使用独立数据库会话，避免并发任务共享 AsyncSession
    """
    worker_id = worker_id or f"worker-{settings.app_version}"
    async with _lock(plan_id):
        async with AsyncSessionLocal() as db:
            plan = (await db.execute(
                select(AgentPlan).where(AgentPlan.id == plan_id,
                                        AgentPlan.organization_id == organization_id)
            )).scalar_one_or_none()
            if plan is None:
                return {"error": "plan_not_found"}
            if plan.status in ("paused", "terminated", "cancelled", "rejected"):
                return {"plan_id": plan_id, "status": plan.status}
            if plan.status in ("queued", "approved"):
                plan.status = "running"
                await db.commit()

            runtime = await runtime_config.get_all(db, organization_id)
            strategy = plan.strategy or {}
            max_concurrent = int(strategy.get("max_concurrent") or
                                 runtime.get("max_global_concurrency") or 1)
            max_concurrent = max(1, min(max_concurrent, 64))
            target_limit = int(strategy.get("max_target_concurrency") or
                               runtime.get("max_target_concurrency") or 1)
            target_limit = max(1, min(target_limit, 32))

            active: Dict[str, asyncio.Task] = {}
            max_iterations = 400
            iterations = 0
            while iterations < max_iterations:
                iterations += 1
                runtime = await runtime_config.get_all(db, organization_id)
                if not runtime.get("automation_enabled", False):
                    plan.status = "paused"
                    await db.commit()
                    event_bus.bus.publish_plan(plan_id, "plan.circuit_open",
                                               {"reason": "全局自动执行开关关闭"})
                    break

                await db.refresh(plan)
                if plan.status in ("paused", "terminated", "cancelled", "rejected"):
                    break

                # 补满并发槽位；依赖未就绪的任务不会被返回
                while len(active) < max_concurrent:
                    task = await _claim_next(db, plan_id, worker_id)
                    if task is None:
                        break
                    active[task.id] = asyncio.create_task(
                        _run_claimed_task(plan_id, task.id, organization_id, worker_id, target_limit)
                    )

                if not active:
                    if await _finalize_if_done(db, plan):
                        break
                    await asyncio.sleep(min(1.0, settings.scheduler_poll_seconds / 3))
                    await db.refresh(plan)
                    if plan.status in ("paused", "terminated"):
                        break
                    continue

                done, _pending = await asyncio.wait(
                    list(active.values()), timeout=settings.scheduler_poll_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for finished in done:
                    for tid, handle in list(active.items()):
                        if handle is finished:
                            active.pop(tid, None)
                            break
                    exc = finished.exception()
                    if exc is not None:  # 调度器不因单任务异常退出
                        event_bus.bus.publish_plan(plan_id, "task.worker_error",
                                                   {"error": exc.__class__.__name__})

            if plan.status in ("terminated", "cancelled") and active:
                for handle in active.values():
                    handle.cancel()
                await asyncio.gather(*active.values(), return_exceptions=True)
                active.clear()

            await _finalize_if_done(db, plan)
            await db.refresh(plan)
            return {"plan_id": plan.id, "status": plan.status,
                    "max_concurrent": max_concurrent,
                    "review_summary": plan.review_summary}


def _target_semaphore(host: str, limit: int) -> asyncio.Semaphore:
    key = f"{host}|{limit}"
    sem = _target_semaphores.get(key)
    if sem is None:
        sem = asyncio.Semaphore(limit)
        _target_semaphores[key] = sem
    return sem


async def _heartbeat_loop(task_id: str) -> None:
    interval = max(5, settings.task_lease_seconds // 3)
    while True:
        try:
            async with AsyncSessionLocal() as hdb:
                await _heartbeat(hdb, task_id)
        except Exception:  # noqa: BLE001 - 心跳失败不终止任务，租约到期后可由调度器重领
            pass
        await asyncio.sleep(interval)


async def _run_claimed_task(plan_id: str, task_id: str, organization_id: str,
                            worker_id: str, target_limit: int) -> None:
    async with AsyncSessionLocal() as db:
        task = (await db.execute(
            select(AgentTask).where(AgentTask.id == task_id,
                                    AgentTask.organization_id == organization_id)
        )).scalar_one_or_none()
        plan = (await db.execute(
            select(AgentPlan).where(AgentPlan.id == plan_id,
                                    AgentPlan.organization_id == organization_id)
        )).scalar_one_or_none()
        if task is None or plan is None or task.status != "running":
            return

        event_bus.bus.publish_plan(plan_id, "task.running", {
            "task_id": task.id, "name": task.name, "attempt": task.attempt_count,
        })
        host = (task.constraints or {}).get("asset_ref", {}).get("host", "") or "unknown"
        heartbeat = asyncio.create_task(_heartbeat_loop(task.id))
        try:
            async with _target_semaphore(host, target_limit):
                result = await execute_task(db, task, plan, worker_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            result = {"status": "failed", "summary": f"执行异常: {exc.__class__.__name__}",
                      "error_code": getattr(exc, "code", "TASK_ERROR"),
                      "structured_result": {}, "raw_output": str(exc)}
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)

        # 终止/取消可能在工具执行期间发生，禁止把结果覆盖到终态
        async with _finalize_lock:
            await db.refresh(task)
            await db.refresh(plan)
            if task.status in ("terminated", "cancelled"):
                return
            if result.get("status") == "success":
                await _finish_task_success(db, task, plan, result, plan.created_by)
            else:
                await _finish_task_failure(
                    db, task, plan,
                    f"{result.get('error_code', '')} {result.get('summary', '')}".strip(),
                    plan.created_by,
                )


async def execute_single_task(task_id: str, organization_id: str, actor_id: str) -> dict:
    async with AsyncSessionLocal() as db:
        task = (await db.execute(
            select(AgentTask).where(AgentTask.id == task_id,
                                    AgentTask.organization_id == organization_id)
        )).scalar_one_or_none()
        if task is None:
            return {"error": "task_not_found"}
        plan = (await db.execute(select(AgentPlan).where(AgentPlan.id == task.plan_id))).scalar_one()
        previous = task.status
        task.status = "running"
        task.attempt_count += 1
        task.started_at = _now()
        await agent_service._record_task_event(db, task, "task.manual_execute", previous, "running",
                                               actor_id)
        await db.commit()
        try:
            result = await execute_task(db, task, plan, f"manual-{actor_id}")
        except Exception as exc:  # noqa: BLE001
            result = {"status": "failed", "summary": f"执行异常: {exc}",
                      "error_code": getattr(exc, "code", "TASK_ERROR")}
        if result.get("status") == "success":
            await _finish_task_success(db, task, plan, result, actor_id)
        else:
            await _finish_task_failure(db, task, plan, result.get("summary", "失败"), actor_id)
        return result

