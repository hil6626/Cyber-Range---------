"""权限服务：角色与权限集合从服务端数据库加载，不信任客户端声明。"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Role, RolePermission, UserRole


async def load_user_roles(db: AsyncSession, user_id: str) -> list[str]:
    result = await db.execute(
        select(Role.role_key)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id)
    )
    return [r for r in result.scalars().all()]


async def load_user_permissions(db: AsyncSession, user_id: str) -> list[str]:
    result = await db.execute(
        select(RolePermission.permission_key)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user_id)
    )
    return sorted(set(result.scalars().all()))


def has_permission(permissions: list[str], required: str) -> bool:
    # super_admin 通配；其余按精确权限键
    return required in permissions or "super_admin" in permissions
