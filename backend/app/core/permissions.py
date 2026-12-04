"""RBAC 权限依赖工厂。后端强制校验，前端隐藏按钮不作为权限依据。"""
from fastapi import Depends

from app.core.dependencies import get_current_principal
from app.core.exceptions import permission_denied
from app.services.permission_service import has_permission


def require_permission(permission_key: str):
    async def _dependency(principal: dict = Depends(get_current_principal)) -> dict:
        if not has_permission(principal["permissions"], permission_key):
            raise permission_denied(permission_key)
        return principal

    return _dependency


def require_any_permission(*permission_keys: str):
    async def _dependency(principal: dict = Depends(get_current_principal)) -> dict:
        if not any(has_permission(principal["permissions"], key) for key in permission_keys):
            raise permission_denied("|".join(permission_keys))
        return principal

    return _dependency
