"""Agent 运行时：任务租约、依赖调度、真实工具执行、反馈回填、动态裁剪与复盘。

单实例进程内调度（Docker Compose 单副本）；多副本部署时应以 Redis 锁 +
PostgreSQL `FOR UPDATE SKIP LOCKED` 扩展。任务权威状态始终在数据库。
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import select, update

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


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _lock(plan_id: str) -> asyncio.Lock:
    if plan_id not in _plan_locks:
        _plan_locks[plan_id] = asyncio.Lock()
    return _plan_locks[plan_id]


async def start_plan(db, plan_id: str, principal: dict, schedule: bool = True) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status == "awaiting_approval":
        raise agent_service.approval_required()
    if plan.status not in ("approved", "queued", "failed"):
        raise agent_service.resource_conflict(f"规划状态 {plan.status} 不可启动")

    runtime = await runtime_config.get_all(db, plan.organization_id)
    if not runtime.get("automation_enabled", False):
        raise policy_service.policy_denied("全局自动执行总开关已关闭")
    if not runtime.get("planner_enabled", True):
        raise policy_service.policy_denied("Agent 规划引擎开关已关闭")

    for asset_id in plan.asset_ids:
        await agent_service.authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    policy = policy_service.evaluate_plan(plan.task_type, plan.objective, plan.constraints)
    if not policy["allowed"]:
        raise policy_service.policy_denied("；".join(policy["reasons"]))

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
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.queued", {"status": plan.status})
    await notification_service.notify(db, plan.organization_id, "plan",
                                      f"规划已进入执行队列：{plan.name}", commit=True)
    if schedule:
        asyncio.create_task(run_plan(plan.id, plan.organization_id))
    return plan


async def pause_plan(db, plan_id: str, principal: dict) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status != "running":
        raise agent_service.resource_conflict("仅运行中的规划可暂停")
    plan.status = "paused"
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.paused", {"status": plan.status})
    return plan


async def resume_plan(db, plan_id: str, principal: dict, schedule: bool = True) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status != "paused":
        raise agent_service.resource_conflict("仅已暂停的规划可恢复")
    for asset_id in plan.asset_ids:
        await agent_service.authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    plan.status = "running"
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.resumed", {"status": plan.status})
    if schedule:
        asyncio.create_task(run_plan(plan.id, plan.organization_id))
    return plan


async def terminate_plan(db, plan_id: str, principal: dict) -> AgentPlan:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status in ("completed", "cancelled", "rejected"):
        raise agent_service.resource_conflict("当前状态不可终止")
    plan.status = "terminated"
    await db.execute(
        update(AgentTask).where(AgentTask.plan_id == plan.id,
                                AgentTask.status.in_(["pending", "queued", "running"]))
        .values(status="terminated")
    )
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.terminated", {"status": plan.status})
    return plan


async def replan(db, plan_id: str, principal: dict, schedule: bool = True) -> dict:
    plan = await agent_service._get_plan(db, plan_id, principal["organization_id"])
    if plan.status not in ("failed", "paused", "running", "reviewing", "completed"):
        raise agent_service.resource_conflict("当前状态不可重新规划")
    runtime = await runtime_config.get_all(db, plan.organization_id)
    if not runtime.get("planner_enabled", True):
        raise policy_service.policy_denied("Agent 规划引擎开关已关闭")

    tasks = (await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))).scalars().all()
    reopened = 0
    for task in tasks:
        if task.status in ("failed", "cancelled", "skipped", "terminated"):
            task.status = "pending"
            task.attempt_count = 0
            task.prune_reason = ""
            task.last_error = ""
            reopened += 1
    await agent_service.add_version(db, plan, f"重新规划：重开 {reopened} 个任务", principal["user_id"],
                                    {"reopened_task_ids": [t.id for t in tasks if t.status == "pending"]})
    if plan.status != "approved":
        plan.status = "queued"
    plan.started_at = plan.started_at or _now()
    await db.commit()
    event_bus.bus.publish_plan(plan.id, "plan.replanned",
                               {"reopened": reopened, "version": plan.version})
    if schedule:
        asyncio.create_task(run_plan(plan.id, plan.organization_id))
    return {"plan_id": plan.id, "reopened": reopened, "version": plan.version, "status": plan.status}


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
    created_risks = []
    for finding in findings:
        if finding.get("severity") not in ("medium", "high", "critical"):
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
        created_risks.append(risk.id)

    # 画像草稿：发现 / 依据 / 验证 / 结论
    profile = (await db.execute(
        select(AssetProfile).where(AssetProfile.asset_id == asset_id,
                                   AssetProfile.organization_id == plan.organization_id)
    )).scalar_one_or_none()
    snapshot = dict(profile.snapshot) if profile else {}
    snapshot.setdefault("basic_info", {"asset_id": asset_id})
    snapshot.setdefault("discovery_list", [])
    snapshot.setdefault("risk_list", [])
    snapshot.setdefault("attempt_history", [])
    snapshot.setdefault("review_summary", "")
    for finding in findings:
        snapshot["discovery_list"].append({
            "path": structured.get("url", ""), "method": "HTTP",
            "status_code": structured.get("status_code"), "evidence": finding.get("detail"),
        })
    for risk_id in created_risks:
        snapshot["risk_list"].append({"risk_id": risk_id, "source_knowledge": {"source_type": "tool"},
                                      "verify_action": {"tool_key": task.tool_ref.get("tool_key")},
                                      "verify_result": "success", "conclusion": "配置观察项"})
    snapshot["review_summary"] = f"最近一次自动检查：{len(findings)} 项观察，{len(created_risks)} 项风险入蓝方"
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
    summary = {
        "total": len(tasks), "success": len(success), "failed": len(failed),
        "skipped": len(skipped),
        "retries": sum(t.attempt_count for t in tasks),
        "evidence_ids": [eid for t in tasks for eid in (t.evidence_ids or [])],
        "failed_tasks": [{"task_id": t.id, "name": t.name, "error": t.last_error} for t in failed],
        "skipped_tasks": [{"task_id": t.id, "name": t.name, "reason": t.prune_reason} for t in skipped],
        "duration_seconds": round(((_now() - plan.started_at).total_seconds()
                                   if plan.started_at else 0), 1),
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
                                           plan_id=plan.id)
    return await _analysis_task(db, task, plan)


async def run_plan(plan_id: str, organization_id: str, worker_id: Optional[str] = None) -> dict:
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
                if plan.status == "paused":
                    break
                task = await _claim_next(db, plan_id, worker_id)
                if task is None:
                    if await _finalize_if_done(db, plan):
                        break
                    await asyncio.sleep(min(1.0, settings.scheduler_poll_seconds / 3))
                    await db.refresh(plan)
                    if plan.status in ("paused", "terminated"):
                        break
                    # 没有可执行任务且未完成，通常是在等待运行中的任务；继续轮询
                    continue

                event_bus.bus.publish_plan(plan_id, "task.running", {
                    "task_id": task.id, "name": task.name, "attempt": task.attempt_count,
                })
                try:
                    result = await execute_task(db, task, plan, worker_id)
                except Exception as exc:  # noqa: BLE001
                    result = {"status": "failed", "summary": f"执行异常: {exc.__class__.__name__}",
                              "error_code": getattr(exc, "code", "TASK_ERROR"),
                              "structured_result": {}, "raw_output": str(exc)}
                await _heartbeat(db, task.id)

                if result.get("status") == "success":
                    await _finish_task_success(db, task, plan, result, plan.created_by)
                else:
                    await _finish_task_failure(db, task, plan,
                                               f"{result.get('error_code', '')} {result.get('summary', '')}".strip(),
                                               plan.created_by)
                await db.refresh(plan)

            await _finalize_if_done(db, plan)
            await db.refresh(plan)
            return {"plan_id": plan.id, "status": plan.status,
                    "review_summary": plan.review_summary}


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
