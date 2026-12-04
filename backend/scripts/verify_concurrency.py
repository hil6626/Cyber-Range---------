"""并发调度验证脚本（真实事件循环 + 真实数据库，仅替换工具执行为可控延时）。

用法：
    .\\.venv\\Scripts\\python.exe scripts\\verify_concurrency.py

输出每个场景的峰值并发、任务状态与耗时，用于验证：
1) 全局 max_concurrent 上限；
2) 单目标 max_target_concurrency 上限；
3) 依赖任务不被提前执行（依赖未完成时下游保持 queued/pending）。
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid

from sqlalchemy import select

DB_FILE = os.path.join(os.path.dirname(__file__), "..", "concurrency_test.db")
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./concurrency_test.db"
os.environ.setdefault("AUTOMATION_ENABLED", "true")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import AsyncSessionLocal, engine  # noqa: E402
from app.main import app as _app  # noqa: E402,F401 触发全部模型注册
from app.models.base import Base  # noqa: E402
from app.models.core import Organization  # noqa: E402
from app.models.red import AgentPlan, AgentTask, AgentTaskDependency  # noqa: E402
from app.services import agent_runtime, runtime_config  # noqa: E402


async def _prepare(tasks_count: int, max_target: int, with_dependency: bool = False):
    async with AsyncSessionLocal() as db:
        org = Organization(name="并发验证组织", slug=f"conc-{uuid.uuid4().hex[:8]}")
        db.add(org)
        await db.flush()
        plan = AgentPlan(
            organization_id=org.id, name="并发调度验证", objective="scheduler-concurrency",
            task_type="defensive_assessment", status="approved", asset_ids=[],
            strategy={"max_concurrent": tasks_count, "max_target_concurrency": max_target},
        )
        db.add(plan)
        await db.flush()
        created = []
        for index in range(tasks_count):
            task = AgentTask(
                organization_id=org.id, plan_id=plan.id, name=f"并发任务{index + 1}",
                task_type="configuration_review", status="queued",
                constraints={"asset_ref": {"asset_id": "asset-1", "host": "127.0.0.1",
                                           "port": 18080, "protocol": "http"}},
                task_params={}, tool_ref={}, knowledge_refs=[],
            )
            db.add(task)
            created.append(task)
        await db.flush()
        if with_dependency:
            db.add(AgentTaskDependency(task_id=created[1].id,
                                       depends_on_task_id=created[0].id))
        await db.commit()
        return plan.id, org.id


async def _run_scenario(label: str, tasks_count: int, max_target: int,
                        with_dependency: bool = False) -> dict:
    plan_id, org_id = await _prepare(tasks_count, max_target, with_dependency)
    state = {"active": 0, "peak": 0, "order": [], "completed": []}

    original_get_all = runtime_config.get_all

    async def fake_get_all(_db, _org_id):
        return {
            "automation_enabled": True, "planner_enabled": True,
            "auto_retry_enabled": True, "lateral_move_enabled": False,
            "auto_execute_confidence": 0.7, "manual_review_confidence": 0.4,
            "max_global_concurrency": tasks_count + 4,
            "max_target_concurrency": max_target, "max_target_rps": 50,
            "knowledge_weights": {},
        }

    async def fake_execute(_db, task, _plan, _worker):
        state["active"] += 1
        state["peak"] = max(state["peak"], state["active"])
        state["order"].append(task.name)
        try:
            await asyncio.sleep(0.35)
            return {"status": "success", "summary": "并发验证成功",
                    "structured_result": {}, "duration_ms": 350}
        finally:
            state["active"] -= 1
            state["completed"].append(task.name)

    runtime_config.get_all = fake_get_all
    agent_runtime.execute_task = fake_execute
    started = time.perf_counter()
    result = await agent_runtime.run_plan(plan_id, org_id, worker_id="verify-worker")
    elapsed = round(time.perf_counter() - started, 2)
    runtime_config.get_all = original_get_all

    async with AsyncSessionLocal() as db:
        tasks = (await db.execute(
            select(AgentTask).where(AgentTask.plan_id == plan_id)
        )).scalars().all()
        statuses = sorted(t.status for t in tasks)
    return {
        "label": label, "plan_id": plan_id, "status": result.get("status"),
        "tasks": len(statuses), "statuses": statuses,
        "peak": state["peak"], "elapsed_seconds": elapsed,
        "completed_order": state["completed"],
        "serial_expected_seconds": round(tasks_count * 0.35, 2),
        "finished": result.get("review_summary", {}).get("success") if isinstance(
            result.get("review_summary"), dict) else None,
    }


async def main() -> int:
    for suffix in ("", "-wal", "-shm"):
        path = os.path.abspath(DB_FILE + suffix)
        if os.path.exists(path):
            os.remove(path)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    scenarios = []
    # 场景 1：6 个独立任务，单目标并发 3 → 峰值应为 3
    scenarios.append(await _run_scenario("global6-target3", 6, 3))
    # 场景 2：6 个独立任务，单目标并发 6 → 峰值应为 6
    scenarios.append(await _run_scenario("global6-target6", 6, 6))
    # 场景 3：3 个任务，其中任务2依赖任务1 → 任务2不得与任务1同时运行
    scenarios.append(await _run_scenario("dependency", 3, 3, with_dependency=True))

    print("CONCURRENCY_RESULTS")
    for item in scenarios:
        print(item)

    dep_order = scenarios[2]["completed_order"]
    dependency_ok = dep_order.index("并发任务1") < dep_order.index("并发任务2")
    ok = (
        scenarios[0]["peak"] == 3 and scenarios[0]["status"] == "completed"
        and scenarios[1]["peak"] == 6 and scenarios[1]["status"] == "completed"
        and scenarios[0]["elapsed_seconds"] < scenarios[0]["serial_expected_seconds"]
        and scenarios[1]["elapsed_seconds"] < scenarios[1]["serial_expected_seconds"]
        and scenarios[2]["status"] == "completed"
        and all(s == "completed" for s in scenarios[2]["statuses"])
        and dependency_ok
    )
    print(f"CONCURRENCY_CHECK={'PASS' if ok else 'FAIL'}")
    await engine.dispose()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
