"""AI 管控 API：模型供应商/配置/路由/调用记录（脚手架只读骨架）。"""
from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.integrations import adapters

router = APIRouter(prefix="/ai", tags=["AI 管控"])


@router.get("/providers")
async def providers(principal: dict = Depends(get_current_principal)):
    return ok({"items": [], "integration": adapters.model_gateway_status().__dict__})


@router.get("/models")
async def models(principal: dict = Depends(get_current_principal)):
    return ok({"items": []})


@router.get("/routing")
async def routing(principal: dict = Depends(get_current_principal)):
    return ok({"items": []})


@router.get("/model-calls/statistics")
async def call_statistics(principal: dict = Depends(get_current_principal)):
    return ok({"total_calls": 0, "success": 0, "failed": 0, "avg_duration_ms": 0})
