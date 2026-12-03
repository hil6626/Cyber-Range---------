"""本地初始化与种子数据。

注意：生产环境数据库结构由 Alembic 迁移管理；本模块的 create_all 仅用于
本地开发/演示快速建表，种子数据为合成示例，不代表生产初始数据。
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select

from app.core.config import settings
from app.core.database import AsyncSessionLocal, engine
from app.core.security import hash_password
from app.models import ai, audit, blue, core, red, system  # noqa: F401  注册全部 ORM 实体
from app.models.base import Base
from app.models.core import (
    Organization,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    AuthorizationRecord,
)
from app.models.red import Asset

PERMISSION_DICTIONARY = [
    ("ai.dashboard.read", "ai", "查看AI管理面板"),
    ("ai.models.manage", "ai", "管理模型配置"),
    ("ai.knowledge.read", "ai", "查看知识库"),
    ("ai.knowledge.sync", "ai", "管理知识同步"),
    ("ai.knowledge.review", "ai", "审核知识"),
    ("ai.agent.configure", "ai", "配置Agent"),
    ("red.assets.read", "red", "查看授权资产"),
    ("red.assets.manage", "red", "管理资产"),
    ("red.profiles.read", "red", "查看资产画像"),
    ("red.plans.create", "red", "创建任务规划"),
    ("red.plans.approve", "red", "审批任务规划"),
    ("red.plans.control", "red", "控制任务状态"),
    ("red.evidence.read", "red", "查看证据"),
    ("blue.risks.read", "blue", "查看风险"),
    ("blue.remediations.manage", "blue", "管理风险修复"),
    ("blue.retests.manage", "blue", "管理复测"),
    ("system.users.manage", "system", "管理用户"),
    ("system.roles.manage", "system", "管理角色"),
    ("system.authorization.manage", "system", "管理授权"),
    ("system.audit.read", "system", "查看审计日志"),
    ("system.backup.manage", "system", "管理备份"),
]

ROLE_PERMISSIONS = {
    "super_admin": [p[0] for p in PERMISSION_DICTIONARY],
    "ai_admin": ["ai.dashboard.read", "ai.models.manage", "ai.knowledge.read",
                 "ai.knowledge.sync", "ai.agent.configure"],
    "red_operator": ["red.assets.read", "red.profiles.read", "red.plans.create", "red.evidence.read"],
    "blue_analyst": ["blue.risks.read", "blue.remediations.manage", "blue.retests.manage"],
    "knowledge_reviewer": ["ai.knowledge.read", "ai.knowledge.review"],
    "auditor": ["system.audit.read"],
}

ROLE_NAMES = {
    "super_admin": "系统管理员",
    "ai_admin": "AI 管控管理员",
    "red_operator": "红方授权操作员",
    "blue_analyst": "蓝方风险分析员",
    "knowledge_reviewer": "知识审核员",
    "auditor": "审计员",
}


async def create_schema_local() -> None:
    """本地演示建表；生产请使用 `alembic upgrade head`。"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def seed_if_empty() -> None:
    async with AsyncSessionLocal() as db:
        existing = await db.scalar(select(func.count()).select_from(Organization))
        if existing:
            return

        org = Organization(name="默认组织", slug="default-org", status="active")
        db.add(org)
        await db.flush()

        # 权限字典
        permission_objs: dict[str, Permission] = {}
        for key, module, desc in PERMISSION_DICTIONARY:
            p = Permission(permission_key=key, module=module, description=desc)
            db.add(p)
            permission_objs[key] = p
        await db.flush()

        # 角色与角色权限
        role_objs: dict[str, Role] = {}
        for role_key, _ in ROLE_PERMISSIONS.items():
            role = Role(role_key=role_key, name=ROLE_NAMES[role_key],
                        description=ROLE_NAMES[role_key], is_system=True, organization_id=org.id)
            db.add(role)
            role_objs[role_key] = role
        await db.flush()
        for role_key, perm_keys in ROLE_PERMISSIONS.items():
            for pk in perm_keys:
                db.add(RolePermission(role_id=role_objs[role_key].id, permission_key=pk))

        # 种子管理员（本地演示；生产首次登录必须改密）
        admin = User(
            organization_id=org.id,
            username=settings.seed_admin_username,
            display_name="System Administrator",
            password_hash=hash_password(settings.seed_admin_password),
            status="active",
        )
        db.add(admin)
        await db.flush()
        db.add(UserRole(user_id=admin.id, role_id=role_objs["super_admin"].id))

        # 合成示例资产与有效授权（演示闭环用）
        asset = Asset(
            organization_id=org.id,
            name="示例 Web 服务器",
            hostname="demo-web-01",
            ip_address="10.0.0.10",
            asset_type="host",
            environment="internal",
            criticality="medium",
            description="本地演示合成资产，非真实生产目标",
        )
        db.add(asset)
        await db.flush()
        db.add(AuthorizationRecord(
            organization_id=org.id,
            asset_id=asset.id,
            authorized_by=admin.id,
            status="active",
            authorization_version=1,
            operation_scope=["configuration_review", "passive_analysis", "evidence_collection"],
            valid_from=datetime.now(timezone.utc),
            expires_at=None,
        ))

        await db.commit()
