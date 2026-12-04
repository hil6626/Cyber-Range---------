"""用户、角色与权限管理 API（RBAC 真实落库）。"""
from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found, resource_conflict, validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.core.security import hash_password
from app.models.core import Permission, Role, RolePermission, User, UserRole

users_router = APIRouter(prefix="/users", tags=["用户管理"])
roles_router = APIRouter(prefix="/roles", tags=["角色管理"])
permissions_router = APIRouter(prefix="/permissions", tags=["权限字典"])


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern="^[A-Za-z0-9_.\\-]+$")
    password: str = Field(min_length=10, max_length=128)
    display_name: str = ""
    email: Optional[str] = None
    role_ids: List[str] = []


class UserUpdate(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    status: Optional[str] = Field(default=None, pattern="^(active|disabled)$")
    role_ids: Optional[List[str]] = None
    password: Optional[str] = Field(default=None, min_length=10, max_length=128)


class RoleCreate(BaseModel):
    role_key: str = Field(min_length=2, max_length=60, pattern="^[a-z0-9_.\\-]+$")
    name: str = Field(min_length=1, max_length=120)
    description: str = ""


async def _role_ids_for(db: AsyncSession, user_id: str) -> List[str]:
    rows = (await db.execute(select(UserRole).where(UserRole.user_id == user_id))).scalars().all()
    return [r.role_id for r in rows]


@users_router.get("")
async def list_users(principal: dict = Depends(require_permission("system.users.manage")),
                     db: AsyncSession = Depends(get_db)):
    users = (await db.execute(
        select(User).where(User.organization_id == principal["organization_id"]).order_by(User.username)
    )).scalars().all()
    items = []
    for user in users:
        items.append({"id": user.id, "username": user.username, "display_name": user.display_name,
                      "email": user.email, "status": user.status,
                      "last_login_at": user.last_login_at,
                      "role_ids": await _role_ids_for(db, user.id)})
    return ok(items)


@users_router.post("", status_code=201)
async def create_user(payload: UserCreate,
                      principal: dict = Depends(require_permission("system.users.manage")),
                      db: AsyncSession = Depends(get_db)):
    existing = (await db.execute(
        select(User).where(User.organization_id == principal["organization_id"],
                           User.username == payload.username)
    )).scalar_one_or_none()
    if existing:
        raise resource_conflict("用户名已存在")
    user = User(organization_id=principal["organization_id"], username=payload.username,
                display_name=payload.display_name or payload.username,
                email=payload.email, password_hash=hash_password(payload.password),
                status="active")
    db.add(user)
    await db.flush()
    for role_id in payload.role_ids:
        role = (await db.execute(select(Role).where(Role.id == role_id,
                                                    Role.organization_id == principal["organization_id"])
                                 )).scalar_one_or_none()
        if role:
            db.add(UserRole(user_id=user.id, role_id=role.id))
    await db.commit()
    return ok({"id": user.id}, code="CREATED", message="用户已创建")


@users_router.patch("/{user_id}")
async def update_user(user_id: str, payload: UserUpdate,
                      principal: dict = Depends(require_permission("system.users.manage")),
                      db: AsyncSession = Depends(get_db)):
    user = (await db.execute(
        select(User).where(User.id == user_id, User.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if user is None:
        raise not_found("用户")
    if payload.display_name is not None:
        user.display_name = payload.display_name
    if payload.email is not None:
        user.email = payload.email
    if payload.status is not None:
        if user.id == principal["user_id"] and payload.status == "disabled":
            raise validation_error("不能停用当前登录用户")
        user.status = payload.status
    if payload.password:
        user.password_hash = hash_password(payload.password)
        user.token_version += 1
    if payload.role_ids is not None:
        await db.execute(delete(UserRole).where(UserRole.user_id == user.id))
        for role_id in payload.role_ids:
            role = (await db.execute(select(Role).where(Role.id == role_id,
                                                        Role.organization_id == principal["organization_id"])
                                     )).scalar_one_or_none()
            if role:
                db.add(UserRole(user_id=user.id, role_id=role.id))
    await db.commit()
    return ok({"id": user.id}, message="用户已更新")


@roles_router.get("")
async def list_roles(principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    roles = (await db.execute(
        select(Role).where(Role.organization_id == principal["organization_id"]).order_by(Role.role_key)
    )).scalars().all()
    items = []
    for role in roles:
        perms = (await db.execute(
            select(RolePermission).where(RolePermission.role_id == role.id)
        )).scalars().all()
        items.append({"id": role.id, "role_key": role.role_key, "name": role.name,
                      "description": role.description, "is_system": role.is_system,
                      "permissions": [p.permission_key for p in perms]})
    return ok(items)


@roles_router.post("", status_code=201)
async def create_role(payload: RoleCreate,
                      principal: dict = Depends(require_permission("system.roles.manage")),
                      db: AsyncSession = Depends(get_db)):
    existing = (await db.execute(
        select(Role).where(Role.organization_id == principal["organization_id"],
                           Role.role_key == payload.role_key)
    )).scalar_one_or_none()
    if existing:
        raise resource_conflict("角色标识已存在")
    role = Role(organization_id=principal["organization_id"], role_key=payload.role_key,
                name=payload.name, description=payload.description, is_system=False)
    db.add(role)
    await db.commit()
    await db.refresh(role)
    return ok({"id": role.id}, code="CREATED")


@roles_router.put("/{role_id}/permissions")
async def set_role_permissions(role_id: str, payload: dict,
                               principal: dict = Depends(require_permission("system.roles.manage")),
                               db: AsyncSession = Depends(get_db)):
    role = (await db.execute(
        select(Role).where(Role.id == role_id, Role.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if role is None:
        raise not_found("角色")
    if role.role_key == "super_admin":
        raise validation_error("超级管理员权限不可通过接口修改")
    permission_keys = payload.get("permissions", [])
    valid = {p.permission_key for p in (await db.execute(select(Permission))).scalars().all()}
    invalid = [p for p in permission_keys if p not in valid]
    if invalid:
        raise validation_error(f"未知权限: {invalid[:5]}")
    await db.execute(delete(RolePermission).where(RolePermission.role_id == role.id))
    for key in permission_keys:
        db.add(RolePermission(role_id=role.id, permission_key=key))
    await db.commit()
    return ok({"role_id": role.id, "permissions": permission_keys}, message="角色权限已更新")


@permissions_router.get("")
async def list_permissions(principal: dict = Depends(get_current_principal),
                           db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Permission).order_by(Permission.module, Permission.permission_key))).scalars().all()
    return ok([{"permission_key": p.permission_key, "module": p.module,
                "description": p.description} for p in rows])

