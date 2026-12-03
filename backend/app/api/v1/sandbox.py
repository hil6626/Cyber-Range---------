"""安卓沙箱 API：当前环境未部署沙箱编排器，统一返回不可用状态（NOT RUN）。"""
from fastapi import APIRouter

from app.core.exceptions import service_unavailable
from app.core.responses import ok

router = APIRouter(prefix="/sandbox", tags=["安卓沙箱"])

NOT_RUNNING = "沙箱编排器未在当前环境部署；样本隔离分析能力待独立沙箱节点接入"


@router.get("/instances")
async def instances():
    raise service_unavailable("SANDBOX_NOT_RUNNING", NOT_RUNNING)


@router.post("/instances")
async def create_instance():
    raise service_unavailable("SANDBOX_NOT_RUNNING", NOT_RUNNING)


@router.get("/jobs")
async def jobs():
    raise service_unavailable("SANDBOX_NOT_RUNNING", NOT_RUNNING)


@router.post("/jobs")
async def create_job():
    raise service_unavailable("SANDBOX_NOT_RUNNING", NOT_RUNNING)
