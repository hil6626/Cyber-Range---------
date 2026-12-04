"""生产首次部署：创建组织与超级管理员（幂等）。

用法（在 backend 目录、已执行 alembic upgrade head 后）：
    set ADMIN_USERNAME=admin
    set ADMIN_PASSWORD=<强口令>
    set ADMIN_ORG=默认组织
    python -m scripts.create_admin
"""
import asyncio
import os
import sys

from sqlalchemy import select

from app.core.database import AsyncSessionLocal
from app.core.security import hash_password
from app.models.core import Organization, Permission, Role, RolePermission, User, UserRole
from app.services.seed_service import PERMISSION_DICTIONARY, ROLE_NAMES, ROLE_PERMISSIONS


async def main() -> int:
    username = os.getenv("ADMIN_USERNAME", "admin")
    password = os.getenv("ADMIN_PASSWORD", "")
    org_name = os.getenv("ADMIN_ORG", "默认组织")
    org_slug = os.getenv("ADMIN_ORG_SLUG", "default")
    if len(password) < 12:
        print("BLOCKED: ADMIN_PASSWORD 必须至少 12 位", file=sys.stderr)
        return 2
    async with AsyncSessionLocal() as db:
        org = (await db.execute(select(Organization).where(Organization.name == org_name))).scalar_one_or_none()
        if org is None:
            org = Organization(name=org_name, slug=org_slug, status="active")
            db.add(org)
            await db.flush()
        # 权限字典全局幂等写入
        existing_perms = {p.permission_key for p in (await db.execute(select(Permission))).scalars().all()}
        for key, module, desc in PERMISSION_DICTIONARY:
            if key not in existing_perms:
                db.add(Permission(permission_key=key, module=module, description=desc))
        await db.flush()
        # 组织内系统角色幂等创建，并同步权限
        for role_key, perm_keys in ROLE_PERMISSIONS.items():
            role = (await db.execute(select(Role).where(Role.organization_id == org.id,
                                                         Role.role_key == role_key))).scalar_one_or_none()
            if role is None:
                role = Role(organization_id=org.id, role_key=role_key,
                            name=ROLE_NAMES.get(role_key, role_key), description=ROLE_NAMES.get(role_key, role_key),
                            is_system=True)
                db.add(role)
                await db.flush()
            current = {rp.permission_key for rp in (await db.execute(
                select(RolePermission).where(RolePermission.role_id == role.id))).scalars().all()}
            for key in perm_keys:
                if key not in current:
                    db.add(RolePermission(role_id=role.id, permission_key=key))
        user = (await db.execute(select(User).where(User.organization_id == org.id,
                                                    User.username == username))).scalar_one_or_none()
        if user is None:
            user = User(organization_id=org.id, username=username, display_name=username,
                        password_hash=hash_password(password), status="active")
            db.add(user)
            await db.flush()
        else:
            user.password_hash = hash_password(password)
            user.status = "active"
        role = (await db.execute(select(Role).where(Role.organization_id == org.id,
                                                    Role.role_key == "super_admin"))).scalar_one_or_none()
        if role is None:
            print("WARN: 未找到 super_admin 角色，请先执行角色/权限种子脚本", file=sys.stderr)
            return 3
        exists = (await db.execute(select(UserRole).where(UserRole.user_id == user.id,
                                                          UserRole.role_id == role.id))).scalar_one_or_none()
        if exists is None:
            db.add(UserRole(user_id=user.id, role_id=role.id))
        await db.commit()
        print(f"OK org={org.id} user={user.id} username={username}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
