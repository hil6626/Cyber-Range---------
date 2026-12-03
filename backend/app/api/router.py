"""v1 路由聚合。"""
from fastapi import APIRouter

from app.api.v1 import (
    agents,
    ai,
    assets,
    audit,
    auth,
    authorization,
    blue,
    evidence,
    knowledge,
    profiles,
    red,
    reports,
    sandbox,
    system_routes,
    tools,
    users_roles,
)

api_router = APIRouter()

api_router.include_router(auth.router)
api_router.include_router(users_roles.users_router)
api_router.include_router(users_roles.roles_router)
api_router.include_router(ai.router)
api_router.include_router(knowledge.router)
api_router.include_router(agents.router)
api_router.include_router(tools.router)
api_router.include_router(assets.router)
api_router.include_router(profiles.router)
api_router.include_router(authorization.router)
api_router.include_router(red.router)
api_router.include_router(sandbox.router)
api_router.include_router(blue.router)
api_router.include_router(evidence.router)
api_router.include_router(reports.router)
api_router.include_router(audit.router)
api_router.include_router(system_routes.system_router)
api_router.include_router(system_routes.monitoring_router)
api_router.include_router(system_routes.backup_router)
api_router.include_router(system_routes.notification_router)
api_router.include_router(system_routes.job_router)
api_router.include_router(system_routes.ws_router)
