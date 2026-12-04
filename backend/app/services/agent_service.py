"""Agent 规划服务：RAG 依据、状态机、审批、版本、幂等与队列输出。

边界：模型/规则只生成候选计划；执行前必须经过授权、策略与人工审批。
所有状态变化写入事件表，规划版本不可覆盖。
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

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
    AssetService,
)
from app.services import authorization_service, event_bus, policy_service, rag_service, runtime_config

QUEUE_STAGES = [
    {"group_name": "asset_discovery", "label": "资产发现", "priority": 1,
     "task_type": "passive_analysis", "tool_key": "tcp_port_probe",
     "operation": "passive_analysis"},
    {"group_name": "fingerprint", "label": "指纹识别", "priority": 2,
     "task_type": "passive_analysis", "tool_key": "http_header_audit",
     "operation": "passive_analysis"},
    {"group_name": "dep_risk_match", "label": "依赖风险匹配", "priority": 3,
     "task_type": "configuration_review", "tool_key": "", "operation": "configuration_review"},
    {"group_name": "evidence_collection", "label": "证据归集", "priority": 4,
     "task_type": "evidence_collection", "tool_key": "", "operation": "evidence_collection"},
]

# 各阶段定义（同一 stage 可按任务类型复用）
STAGE_LIBRARY: Dict[str, dict] = {s["group_name"]: s for s in QUEUE_STAGES}
STAGE_LIBRARY.update({
    "service_probe": {"group_name": "service_probe", "label": "服务 Banner 探测", "priority": 2,
                      "task_type": "service_fingerprint", "tool_key": "tcp_port_probe",
                      "operation": "passive_analysis"},
    "web_security": {"group_name": "web_security", "label": "Web 安全验证", "priority": 3,
                     "task_type": "web_security_check", "tool_key": "http_security_audit",
                     "operation": "active_validation"},
    "auth_probe": {"group_name": "auth_probe", "label": "认证与会话属性检查", "priority": 3,
                   "task_type": "web_auth_check", "tool_key": "http_security_audit",
                   "operation": "configuration_review"},
    "vuln_scan": {"group_name": "vuln_scan", "label": "模板化漏洞评估", "priority": 4,
                  "task_type": "vuln_assessment", "tool_key": "nuclei",
                  "operation": "active_validation"},
    "behavior_sim": {"group_name": "behavior_sim", "label": "无害行为模拟与遥测", "priority": 2,
                     "task_type": "behavior_simulation", "tool_key": "behavior_simulation",
                     "operation": "behavior_simulation"},
    "sample_static": {"group_name": "sample_static", "label": "样本静态分析", "priority": 2,
                      "task_type": "sample_static_analysis", "tool_key": "sample_static_analysis",
                      "operation": "passive_analysis"},
    "log_integrity": {"group_name": "log_integrity", "label": "日志完整性校验", "priority": 2,
                      "task_type": "log_integrity_check", "tool_key": "log_integrity_check",
                      "operation": "evidence_collection"},
    "regression_scan": {"group_name": "regression_scan", "label": "修复后回归复测", "priority": 3,
                        "task_type": "regression_retest", "tool_key": "nuclei",
                        "operation": "active_validation"},
    "persistence": {"group_name": "persistence", "label": "持久化面审计", "priority": 2,
                    "task_type": "persistence_audit", "tool_key": "persistence_audit",
                    "operation": "configuration_review"},
    "network_posture": {"group_name": "network_posture", "label": "网络面基线", "priority": 2,
                        "task_type": "network_posture", "tool_key": "network_posture",
                        "operation": "passive_analysis"},
    "credential_hygiene": {"group_name": "credential_hygiene", "label": "凭据卫生检查", "priority": 2,
                           "task_type": "credential_hygiene", "tool_key": "credential_hygiene",
                           "operation": "evidence_collection"},
    "segment_check": {"group_name": "segment_check", "label": "分段有效性验证", "priority": 2,
                      "task_type": "network_segment_check", "tool_key": "network_segment_check",
                      "operation": "active_validation"},
    "c2_sim": {"group_name": "c2_sim", "label": "C2 回环通信模拟", "priority": 2,
               "task_type": "c2_simulation", "tool_key": "c2_simulation",
               "operation": "behavior_simulation"},
    "edr_eval": {"group_name": "edr_eval", "label": "EDR 遥测覆盖评估", "priority": 2,
                 "task_type": "edr_validation", "tool_key": "edr_telemetry",
                 "operation": "forensics"},
})

# 任务类型 -> 队列阶段（保持串行依赖链）
TASK_STAGE_SETS: Dict[str, List[str]] = {
    "configuration_review": ["asset_discovery", "fingerprint", "dep_risk_match", "evidence_collection"],
    "passive_analysis": ["asset_discovery", "fingerprint", "dep_risk_match", "evidence_collection"],
    "defensive_assessment": ["asset_discovery", "fingerprint", "dep_risk_match", "evidence_collection"],
    "asset_discovery": ["asset_discovery", "fingerprint", "evidence_collection"],
    "service_fingerprint": ["fingerprint", "service_probe", "evidence_collection"],
    "web_auth_check": ["fingerprint", "auth_probe", "evidence_collection"],
    "vuln_assessment": ["asset_discovery", "fingerprint", "vuln_scan", "evidence_collection"],
    "web_security_check": ["fingerprint", "web_security", "evidence_collection"],
    "behavior_simulation": ["behavior_sim", "evidence_collection"],
    "sample_static_analysis": ["sample_static", "evidence_collection"],
    "log_integrity_check": ["log_integrity", "evidence_collection"],
    "persistence_audit": ["persistence", "evidence_collection"],
    "network_posture": ["network_posture", "evidence_collection"],
    "credential_hygiene": ["credential_hygiene", "evidence_collection"],
    "network_segment_check": ["segment_check", "evidence_collection"],
    "c2_simulation": ["c2_sim", "evidence_collection"],
    "edr_validation": ["edr_eval", "evidence_collection"],
    "regression_retest": ["fingerprint", "vuln_scan", "web_security", "evidence_collection"],
    "evidence_collection": ["evidence_collection"],
}


def stages_for(task_type: str) -> List[dict]:
    names = TASK_STAGE_SETS.get(task_type)
    if not names:
        raise policy_denied(f"任务类型 {task_type} 没有可执行阶段模板")
    return [STAGE_LIBRARY[n] for n in names]

PLAN_TRANSITIONS: Dict[str, set[str]] = {
    "draft": {"planning"},
    "planning": {"awaiting_approval"},
    "awaiting_approval": {"approved", "rejected", "cancelled"},
    "approved": {"queued", "cancelled"},
    "queued": {"running", "cancelled"},
    "running": {"reviewing", "paused", "failed", "terminated", "completed"},
    "paused": {"running", "terminated"},
    "reviewing": {"completed", "failed"},
    "failed": {"planning", "queued"},
    "rejected": set(),
    "cancelled": set(),
    "completed": set(),
    "terminated": set(),
}

TASK_TRANSITIONS: Dict[str, set[str]] = {
    "pending": {"queued", "cancelled", "skipped"},
    "queued": {"running", "cancelled", "skipped"},
    "running": {"reviewing", "paused", "failed", "terminated", "completed"},
    "paused": {"running", "terminated"},
    "reviewing": {"completed", "failed"},
    "completed": set(),
    "failed": {"queued", "cancelled"},
    "terminated": set(),
    "cancelled": set(),
    "skipped": set(),
}


def _can_transition(current: str, target: str) -> bool:
    return target in PLAN_TRANSITIONS.get(current, set())


def _can_task_transition(current: str, target: str) -> bool:
    return target in TASK_TRANSITIONS.get(current, set())


async def _record_task_event(db: AsyncSession, task: AgentTask, event_type: str, previous: str,
                             current: str, actor_id: Optional[str], detail: Optional[dict] = None,
                             actor_type: str = "user") -> None:
    db.add(AgentTaskEvent(
        task_id=task.id, event_type=event_type, previous_status=previous, current_status=current,
        actor_type=actor_type, actor_id=actor_id, detail=detail or {},
        created_at=datetime.now(timezone.utc), organization_id=task.organization_id,
    ))


async def _snapshot(plan: AgentPlan, note: str, actor_id: Optional[str]) -> None:
    db_task_rows = None  # 占位，避免误用


async def create_preview(db: AsyncSession, principal: dict, payload: dict,
                         idempotency_key: Optional[str] = None) -> AgentPlan:
    org_id = principal["organization_id"]
    asset_ids: List[str] = list(dict.fromkeys(payload.get("asset_ids", [])))
    task_type = payload.get("task_type", "defensive_assessment")
    constraints = dict(payload.get("constraints", {}) or {})
    request_strategy = dict(payload.get("strategy", {}) or {})
    manual_mode = request_strategy.get("mode") == "manual"
    if request_strategy.get("max_retry") is not None:
        constraints["max_retry"] = request_strategy["max_retry"]
    if request_strategy.get("auto_prune") is not None:
        constraints["auto_prune"] = request_strategy["auto_prune"]
    if request_strategy.get("knowledge_weight"):
        constraints["knowledge_weight"] = request_strategy["knowledge_weight"]
    # 工作台高级限制通过 strategy 或 constraints 传入，两者都接受；strategy 优先覆盖
    for key in ("max_concurrent", "rate_limit", "max_branch", "max_target_concurrency"):
        if request_strategy.get(key) is not None:
            constraints[key] = request_strategy[key]

    runtime = await runtime_config.get_all(db, org_id)
    if not runtime.get("planner_enabled", True):
        raise policy_denied("Agent 规划引擎开关已关闭，退回手动任务模式")
    if not asset_ids:
        raise resource_conflict("至少选择一个授权资产")

    if idempotency_key:
        existing = (await db.execute(
            select(AgentPlan).where(AgentPlan.organization_id == org_id,
                                    AgentPlan.idempotency_key == idempotency_key)
        )).scalar_one_or_none()
        if existing:
            return existing

    assets = (await db.execute(
        select(Asset).where(Asset.organization_id == org_id, Asset.id.in_(asset_ids))
    )).scalars().all()
    if len(assets) != len(asset_ids):
        raise not_found("部分授权资产不存在或不可见")

    for asset in assets:
        await authorization_service.verify_asset(
            db, org_id, asset.id, payload.get("authorization_version"), task_type
        )

    # 行为模拟必须运行在隔离资产上；全部目标为 lab 环境时显式落库该控制项
    if task_type in ("behavior_simulation", "c2_simulation") and "lab_isolation" not in constraints:
        constraints["lab_isolation"] = all((a.environment or "") == "lab" for a in assets)
    if task_type in ("web_security_check", "behavior_simulation", "c2_simulation") and "non_destructive" not in constraints:
        constraints["non_destructive"] = True

    policy = policy_service.evaluate_plan(
        task_type, payload.get("objective", ""), constraints,
        stage="create", context={"asset_count": len(assets)},
    )
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))
    stages = stages_for(task_type)

    weights = constraints.get("knowledge_weight") or runtime.get("knowledge_weights")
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
        idempotency_key=idempotency_key,
        strategy={"max_retry": int(constraints.get("max_retry", 3)),
                  "max_concurrent": int(constraints.get("max_concurrent") or runtime.get("max_global_concurrency", 4)),
                  "max_target_concurrency": int(constraints.get("max_target_concurrency") or
                                                runtime.get("max_target_concurrency", 2)),
                  "rate_limit": int(constraints.get("rate_limit", runtime.get("max_target_rps", 10))),
                  "max_branch": int(constraints.get("max_branch", 20)),
                  "auto_prune": bool(constraints.get("auto_prune", True)),
                  "allow_horizontal_move": False,
                  "knowledge_weight": weights},
    )
    db.add(plan)
    await db.flush()

    queue_groups: List[dict] = [
        {"group_name": s["group_name"], "label": s["label"],
         "group_priority": s["priority"], "tasks": []}
        for s in stages
    ]
    plan_refs: List[dict] = []
    degraded_any = False

    for asset in assets:
        services = (await db.execute(
            select(AssetService).where(AssetService.asset_id == asset.id)
        )).scalars().all()
        primary_port = next((s.port for s in services if s.port in (443, 8443)), None) or \
            next((s.port for s in services if s.port), None) or 443

        query, dep_names = await rag_service.build_asset_query(db, asset)
        if manual_mode:
            rag = {"references": [], "degraded": False}
        else:
            rag = await rag_service.retrieve(db, org_id, query, top_k=12,
                                             weights=weights, dependency_names=dep_names)
        degraded_any = degraded_any or rag.get("degraded", False)
        refs = [{k: r[k] for k in ("knowledge_id", "source_type", "confidence", "file_path",
                                   "source_type", "advisory_only")}
                for r in rag["references"]]
        plan_refs.extend([{**r, "asset_id": asset.id} for r in refs[:6]])

        parent_id: Optional[str] = None
        for stage in stages:
            group_index = [s["group_name"] for s in stages].index(stage["group_name"])
            tool_key = stage["tool_key"]
            params: Dict = {"timeout": 30, "port": primary_port,
                            "protocol": "https" if primary_port in (443, 8443) else "http",
                            "rate_limit": int(constraints.get("rate_limit", runtime.get("max_target_rps", 10)))}
            if stage["group_name"] == "asset_discovery":
                ports = sorted({int(s.port) for s in services if s.port} |
                               {80, 443, 22, 8080})[:12]
                params["ports"] = ports
            elif stage["group_name"] in ("fingerprint", "web_security"):
                params["path"] = "/"
                params["method"] = "GET"
                if stage["group_name"] == "web_security":
                    params["probe_profile"] = "web"
                    params["non_destructive"] = True
            elif stage["group_name"] == "auth_probe":
                params["path"] = "/"
                params["probe_profile"] = "auth"
                params["protected_paths"] = ["/admin", "/api/me"]
            elif stage["group_name"] == "service_probe":
                params["ports"] = [primary_port]
                params["banner_only"] = True
            elif stage["group_name"] == "vuln_scan":
                params["templates"] = constraints.get("nuclei_templates") or "resources/nuclei/headers.yaml"
                params["severity"] = "info,low,medium"
            elif stage["group_name"] == "behavior_sim":
                params["actions"] = constraints.get("sim_actions") or ["dns_resolve", "tcp_connect",
                                                                       "http_get", "temp_file"]
                params["harmless"] = True
                params["non_destructive"] = True
                params["lab_isolation"] = constraints.get("lab_isolation",
                                                          asset.environment == "lab")
            elif stage["group_name"] == "sample_static":
                params["sample_path"] = constraints.get("sample_path", "")
            elif stage["group_name"] == "c2_sim":
                params["heartbeat_count"] = int(constraints.get("heartbeat_count") or 3)
                params["sim_actions"] = ["report_status", "write_test_log", "read_virtual_data"]
                params["harmless"] = True
                params["lab_isolation"] = constraints.get("lab_isolation",
                                                          asset.environment == "lab")
            elif stage["group_name"] == "edr_eval":
                params["timeout"] = 30
            elif stage["group_name"] == "credential_hygiene":
                params["generate"] = True
                params["scan_storage"] = True
            elif stage["group_name"] == "segment_check":
                params["max_ports"] = int(constraints.get("segment_max_ports") or 3)
                params["non_destructive"] = True
            elif stage["group_name"] == "regression_scan":
                params["templates"] = constraints.get("nuclei_templates") or "resources/nuclei/headers.yaml"

            target = {"asset_id": asset.id, "host": asset.ip_address or asset.hostname,
                      "port": primary_port, "protocol": "https" if primary_port in (443, 8443) else "http"}
            dedupe = f"{asset.id}:{stage['group_name']}:{tool_key}:{primary_port}"
            duplicate = (await db.execute(
                select(AgentTask).where(
                    AgentTask.organization_id == org_id,
                    AgentTask.dedupe_key == dedupe,
                    AgentTask.plan_id != plan.id,
                    AgentTask.status.in_(["pending", "queued", "running"]),
                ).limit(1)
            )).scalar_one_or_none()
            task = AgentTask(
                plan_id=plan.id,
                name=f"{asset.name} · {stage['label']}",
                task_type=plan.task_type,
                status="skipped" if duplicate else "pending",
                prune_reason=(f"重复探测：相同资产/阶段/工具/端口已在规划 {duplicate.plan_id} 排队或执行"
                              if duplicate else ""),
                constraints={**constraints, "stage": stage["group_name"],
                             "asset_ref": {"asset_id": asset.id, "host": target["host"]},
                             "operation": stage["operation"]},
                task_params=params,
                knowledge_refs=[r for r in refs if r["confidence"] >= 0.4][:6],
                tool_ref={"tool_key": tool_key, "stage_operation": stage["operation"]} if tool_key else {},
                parent_task_id=parent_id,
                organization_id=org_id,
                max_attempts=int(constraints.get("max_retry", 3)),
                dedupe_key=dedupe,
            )
            db.add(task)
            await db.flush()
            # 串行依赖：每个阶段依赖上一阶段（同一资产内形成真实 DAG 链）
            parent_id = task.id
            queue_groups[group_index]["tasks"].append({
                "task_id": task.id, "task_type": task.task_type,
                "tool_key": tool_key, "state": "waiting",
            })

    plan.knowledge_refs = plan_refs[:50]
    db.add(AgentPlanVersion(
        plan_id=plan.id, version=1,
        snapshot={"name": plan.name, "objective": plan.objective, "asset_ids": asset_ids,
                  "constraints": constraints, "policy": policy, "queue_groups": queue_groups,
                  "knowledge_refs": plan.knowledge_refs,
                  "retrieval_degraded": degraded_any},
        created_by=principal["user_id"],
        change_note="初始规划草案（RAG 依据 + 分层队列）",
        organization_id=org_id,
    ))
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.created", {"status": plan.status, "version": plan.version})
    return plan


async def _get_plan(db: AsyncSession, plan_id: str, org_id: str) -> AgentPlan:
    result = await db.execute(
        select(AgentPlan).where(AgentPlan.id == plan_id, AgentPlan.organization_id == org_id)
    )
    plan = result.scalar_one_or_none()
    if plan is None:
        raise not_found("规划")
    return plan


async def approve_plan(db: AsyncSession, plan_id: str, principal: dict,
                       expected_version: int, comment: str = "") -> AgentPlan:
    plan = await _get_plan(db, plan_id, principal["organization_id"])
    if plan.version != expected_version:
        raise resource_conflict("规划已被修改，请刷新后重试")
    if plan.status != "awaiting_approval":
        raise approval_required()

    for asset_id in plan.asset_ids:
        await authorization_service.verify_asset(
            db, plan.organization_id, asset_id, plan.authorization_version, plan.task_type
        )
    policy = policy_service.evaluate_plan(
        plan.task_type, plan.objective, plan.constraints,
        stage="approve", approved=True, context={"asset_count": len(plan.asset_ids)},
    )
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    previous = plan.status
    plan.status = "approved"
    plan.approved_by = principal["user_id"]
    plan.approved_at = datetime.now(timezone.utc)
    plan.version += 1

    tasks = (await db.execute(select(AgentTask).where(AgentTask.plan_id == plan.id))).scalars().all()
    for task in tasks:
        await _record_task_event(db, task, "plan.approved", previous, "approved",
                                 principal["user_id"], {"comment": comment, "policy": policy})

    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.approved", {"status": plan.status, "version": plan.version})
    return plan


async def reject_plan(db: AsyncSession, plan_id: str, principal: dict, reason: str) -> AgentPlan:
    plan = await _get_plan(db, plan_id, principal["organization_id"])
    if plan.status not in ("awaiting_approval",):
        raise resource_conflict("当前状态不可拒绝")
    plan.status = "rejected"
    plan.rejected_reason = reason
    await db.commit()
    await db.refresh(plan)
    event_bus.bus.publish_plan(plan.id, "plan.rejected", {"reason": reason})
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
    plan = await _get_plan(db, plan_id, org_id)
    tasks = (await db.execute(
        select(AgentTask).where(AgentTask.plan_id == plan.id).order_by(AgentTask.created_at)
    )).scalars().all()

    group_order = [s["group_name"] for s in stages_for(plan.task_type)]
    groups: Dict[str, dict] = {
        name: {"group_name": name,
               "label": STAGE_LIBRARY[name]["label"],
               "group_priority": idx + 1, "tasks": []}
        for idx, name in enumerate(group_order)
    }
    for task in tasks:
        stage = task.constraints.get("stage", "assessment")
        groups.setdefault(stage, {"group_name": stage, "label": stage,
                                  "group_priority": 99, "tasks": []})
        groups[stage]["tasks"].append({
            "task_id": task.id,
            "parent_task_id": task.parent_task_id,
            "task_type": task.task_type,
            "name": task.name,
            "tool_ref": task.tool_ref,
            "knowledge_refs": task.knowledge_refs,
            "task_params": task.task_params,
            "target_ref": {
                **(task.constraints.get("asset_ref") or {}),
                "port": task.task_params.get("port"),
                "protocol": task.task_params.get("protocol"),
            },
            "state": task.status,
            "retry_count": max(0, task.attempt_count - 1),
            "max_attempts": task.max_attempts,
            "prune_reason": task.prune_reason,
            "last_error": task.last_error,
            "result_summary": task.result_summary,
            "feedback": task.output or {},
            "dedupe_key": task.dedupe_key,
            "evidence_ids": task.evidence_ids,
        })

    queue_groups = [groups[name] for name in group_order if name in groups] + [
        g for key, g in groups.items() if key not in group_order
    ]
    summary = {
        "total": len(tasks),
        "success": sum(t.status == "completed" for t in tasks),
        "failed": sum(t.status == "failed" for t in tasks),
        "skipped": sum(t.status in ("cancelled", "skipped") for t in tasks),
        "retries": sum(max(0, t.attempt_count - 1) for t in tasks),
        "running": sum(t.status == "running" for t in tasks),
    }
    asset_group_id = ""
    if plan.asset_ids:
        asset_group_id = (await db.execute(
            select(Asset.group_id).where(Asset.id == plan.asset_ids[0])
        )).scalar_one_or_none() or ""
    return {
        "plan_id": plan.id,
        "asset_group_id": asset_group_id,
        "plan_name": plan.name,
        "status": plan.status,
        "plan_status": plan.status,
        "version": plan.version,
        "strategy": plan.strategy or {"max_retry": 3, "auto_prune": True},
        "knowledge_refs": plan.knowledge_refs,
        "review_summary": plan.review_summary,
        "queue_groups": queue_groups,
        "summary": summary,
        "created_at": plan.created_at,
        "approved_at": plan.approved_at,
        "started_at": plan.started_at,
        "completed_at": plan.completed_at,
    }


async def list_versions(db: AsyncSession, plan_id: str, org_id: str) -> List[dict]:
    await _get_plan(db, plan_id, org_id)
    rows = (await db.execute(
        select(AgentPlanVersion).where(AgentPlanVersion.plan_id == plan_id)
        .order_by(AgentPlanVersion.version.desc())
    )).scalars().all()
    return [{"version": r.version, "change_note": r.change_note, "created_at": r.created_at,
             "snapshot": r.snapshot} for r in rows]


async def list_events(db: AsyncSession, plan_id: str, org_id: str) -> List[dict]:
    await _get_plan(db, plan_id, org_id)
    tasks = (await db.execute(select(AgentTask.id).where(AgentTask.plan_id == plan_id))).scalars().all()
    if not tasks:
        return []
    rows = (await db.execute(
        select(AgentTaskEvent).where(AgentTaskEvent.task_id.in_(tasks))
        .order_by(AgentTaskEvent.created_at.desc()).limit(500)
    )).scalars().all()
    return [{"task_id": e.task_id, "event_type": e.event_type,
             "previous_status": e.previous_status, "current_status": e.current_status,
             "actor_type": e.actor_type, "actor_id": e.actor_id,
             "detail": e.detail, "created_at": e.created_at} for e in rows]


async def control_task(db: AsyncSession, task_id: str, principal: dict, action: str) -> AgentTask:
    result = await db.execute(
        select(AgentTask).where(AgentTask.id == task_id,
                                AgentTask.organization_id == principal["organization_id"])
    )
    task = result.scalar_one_or_none()
    if task is None:
        raise not_found("任务")

    target = {"pause": "paused", "resume": "running", "terminate": "terminated",
              "execute": "queued", "skip": "skipped"}.get(action)
    if target is None:
        raise resource_conflict(f"不支持的操作: {action}")
    if not _can_task_transition(task.status, target):
        raise resource_conflict(f"任务状态 {task.status} 不可执行 {action}")

    if action == "resume":
        plan = (await db.execute(select(AgentPlan).where(AgentPlan.id == task.plan_id))).scalar_one()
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


async def add_version(db: AsyncSession, plan: AgentPlan, note: str, actor_id: Optional[str],
                      extra: Optional[dict] = None) -> None:
    plan.version += 1
    db.add(AgentPlanVersion(
        plan_id=plan.id, version=plan.version,
        snapshot={"name": plan.name, "status": plan.status, "version": plan.version,
                  "knowledge_refs": plan.knowledge_refs, "strategy": plan.strategy,
                  **(extra or {})},
        created_by=actor_id, change_note=note, organization_id=plan.organization_id,
    ))
