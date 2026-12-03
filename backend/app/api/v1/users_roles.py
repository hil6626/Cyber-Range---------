"""用户与角色管理 API（脚手架只读列表）。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.core import Role, User

users_router = APIRouter(prefix="/users", tags=["用户管理"])
roles_router = APIRouter(prefix="/roles", tags=["角色管理"])


@users_router.get("")
async def list_users(principal: dict = Depends(require_permission("system.users.manage")),
                     db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.organization_id == principal["organization_id"]))
    return ok([{"id": u.id, "username": u.username, "display_name": u.display_name,
                "status": u.status, "last_login_at": u.last_login_at} for u in result.scalars().all()])


@roles_router.get("")
async def list_roles(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Role))
    return ok([{"id": r.id, "role_key": r.role_key, "name": r.name, "is_system": r.is_system}
               for r in result.scalars().all()])
