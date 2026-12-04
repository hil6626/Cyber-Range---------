"""策略中心 API：能力矩阵与三态试算（不产生执行）。"""
from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.services import policy_service, security_stack_service

router = APIRouter(prefix="/policy", tags=["策略中心"])


@router.get("/capabilities")
async def capabilities(principal: dict = Depends(get_current_principal)):
    return ok(policy_service.capability_matrix())


@router.get("/security-stack")
async def security_stack(principal: dict = Depends(get_current_principal)):
    """推荐安全产品技术体系。

    该接口只返回推荐与接入边界，不产生任何外部调用或执行动作。
    """
    return ok(security_stack_service.recommendation_matrix())


@router.post("/evaluate")
async def evaluate(payload: dict, principal: dict = Depends(get_current_principal)):
    task_type = payload.get("task_type", "")
    objective = payload.get("objective", "")
    constraints = payload.get("constraints", {}) or {}
    stage = payload.get("stage", "create")
    result = policy_service.evaluate_plan(
        task_type, objective, constraints, stage=stage,
        approved=bool(payload.get("approved")),
        context={"asset_count": int(payload.get("asset_count") or 0)},
    )
    return ok(result)
