"""移动样本沙箱与样本编排 API（对接外部推荐编排服务，未配置时明确不可用）。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.red import SandboxRun
from app.services import sandbox_service

router = APIRouter(prefix="/sandbox", tags=["移动样本沙箱"])


@router.get("/status")
async def status(principal: dict = Depends(require_permission("red.sandbox.run"))):
    return ok(await sandbox_service.health())


@router.get("/nodes")
async def nodes(principal: dict = Depends(require_permission("red.sandbox.run")),
                db: AsyncSession = Depends(get_db)):
    rows = await sandbox_service.list_nodes(db, principal["organization_id"])
    return ok([{"node_id": n.id, "name": n.name, "endpoint": n.endpoint,
                "status": n.status, "capacity": n.capacity,
                "last_heartbeat_at": n.last_heartbeat_at} for n in rows])


@router.post("/nodes", status_code=201)
async def register_node(payload: dict,
                        principal: dict = Depends(require_permission("red.sandbox.manage")),
                        db: AsyncSession = Depends(get_db)):
    node = await sandbox_service.register_node(db, principal, payload)
    return ok({"node_id": node.id}, code="CREATED")


@router.get("/runs")
async def list_runs(principal: dict = Depends(require_permission("red.sandbox.run")),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(SandboxRun).where(SandboxRun.organization_id == principal["organization_id"])
        .order_by(SandboxRun.created_at.desc()).limit(100)
    )).scalars().all()
    return ok([{"run_id": r.id, "sample_name": r.sample_name, "sample_sha256": r.sample_sha256,
                "status": r.status, "result": r.result, "started_at": r.started_at,
                "finished_at": r.finished_at} for r in rows])


@router.post("/runs", status_code=201)
async def submit_run(payload: dict,
                     principal: dict = Depends(require_permission("red.sandbox.run")),
                     db: AsyncSession = Depends(get_db)):
    run = await sandbox_service.submit(db, principal, payload)
    return ok({"run_id": run.id, "status": run.status}, code="CREATED",
              message="样本已提交至沙箱编排服务")


@router.post("/runs/{run_id}/refresh")
async def refresh_run(run_id: str,
                      principal: dict = Depends(require_permission("red.sandbox.run")),
                      db: AsyncSession = Depends(get_db)):
    """从外部编排器同步状态/证据；未配置或外部失败时返回 synced=false，不伪造完成。"""
    return ok(await sandbox_service.refresh_run(db, principal["organization_id"], run_id))


@router.get("/runs/{run_id}")
async def get_run(run_id: str,
                  principal: dict = Depends(require_permission("red.sandbox.run")),
                  db: AsyncSession = Depends(get_db)):
    run = await sandbox_service.get_run(db, principal["organization_id"], run_id)
    return ok({"run_id": run.id, "status": run.status, "result": run.result,
               "evidence_ids": run.evidence_ids})
