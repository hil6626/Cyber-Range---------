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
from app.models.red import Asset, AssetService
from app.models.ai import ModelConfig, ModelProvider, RegisteredTool

PERMISSION_DICTIONARY = [
    ("ai.dashboard.read", "ai", "查看AI管理面板"),
    ("ai.models.manage", "ai", "管理模型配置"),
    ("ai.knowledge.read", "ai", "查看知识库"),
    ("ai.knowledge.sync", "ai", "管理知识同步"),
    ("ai.knowledge.review", "ai", "审核知识"),
    ("ai.agent.configure", "ai", "配置Agent"),
    ("ai.source.search", "ai", "源码线索检索"),
    ("red.assets.read", "red", "查看授权资产"),
    ("red.assets.manage", "red", "管理资产"),
    ("red.profiles.read", "red", "查看资产画像"),
    ("red.plans.read", "red", "查看任务规划"),
    ("red.plans.create", "red", "创建任务规划"),
    ("red.plans.approve", "red", "审批任务规划"),
    ("red.plans.control", "red", "控制任务状态"),
    ("red.evidence.read", "red", "查看证据"),
    ("red.tools.manage", "red", "管理工具池"),
    ("red.tools.execute", "red", "执行受控工具"),
    ("red.sandbox.manage", "red", "管理沙箱节点"),
    ("red.sandbox.run", "red", "提交沙箱样本"),
    ("blue.risks.read", "blue", "查看风险"),
    ("blue.remediations.manage", "blue", "管理风险修复"),
    ("blue.retests.manage", "blue", "管理复测"),
    ("blue.reports.export", "blue", "导出评估报告"),
    ("system.users.manage", "system", "管理用户"),
    ("system.roles.manage", "system", "管理角色"),
    ("system.authorization.manage", "system", "管理授权"),
    ("system.audit.read", "system", "查看审计日志"),
    ("system.backup.manage", "system", "管理备份"),
    ("system.config.manage", "system", "管理运行时配置"),
    ("system.monitor.read", "system", "查看监控"),
    ("system.notifications.read", "system", "查看通知"),
]

ROLE_PERMISSIONS = {
    "super_admin": [p[0] for p in PERMISSION_DICTIONARY],
    "ai_admin": ["ai.dashboard.read", "ai.models.manage", "ai.knowledge.read",
                 "ai.knowledge.sync", "ai.agent.configure", "ai.source.search",
                 "system.monitor.read", "system.notifications.read"],
    "red_operator": ["red.assets.read", "red.assets.manage", "red.profiles.read",
                     "red.plans.read", "red.plans.create", "red.plans.control",
                     "red.evidence.read", "red.tools.execute", "red.sandbox.run",
                     "blue.reports.export", "system.notifications.read"],
    "blue_analyst": ["blue.risks.read", "blue.remediations.manage", "blue.retests.manage",
                     "blue.reports.export", "red.assets.read", "red.profiles.read",
                     "system.notifications.read"],
    "knowledge_reviewer": ["ai.knowledge.read", "ai.knowledge.review", "ai.source.search",
                           "system.notifications.read"],
    "auditor": ["system.audit.read", "system.monitor.read", "red.assets.read",
                "red.plans.read", "blue.risks.read"],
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
            description="本地演示合成资产，非真实生产目标（不可路由）",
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

        # 本机演练目标：仅 127.0.0.1，用于验证执行器真实网络调用（非外部扫描）
        local_asset = Asset(
            organization_id=org.id,
            name="本机演示服务",
            hostname="localhost",
            ip_address="127.0.0.1",
            asset_type="host",
            environment="lab",
            criticality="low",
            description="仅用于本地授权演练：绑定 127.0.0.1:18080 的演示服务",
            tags=["local-lab"],
        )
        db.add(local_asset)
        await db.flush()
        db.add(AuthorizationRecord(
            organization_id=org.id, asset_id=local_asset.id, authorized_by=admin.id,
            status="active", authorization_version=1,
            operation_scope=["configuration_review", "passive_analysis", "evidence_collection"],
            valid_from=datetime.now(timezone.utc), expires_at=None,
            note="仅限本机 127.0.0.1 演练",
        ))
        db.add(AssetService(
            organization_id=org.id, asset_id=local_asset.id, port=18080,
            protocol="http", service_name="demo-http", version="1.0", status="open",
        ))

        # 工具池：内置只读探针默认可用；外部二进制在未安装时执行器明确报错
        tools = [
            dict(tool_key="http_header_audit", name="HTTP 响应头审计",
                 category="passive_analysis", kind="builtin",
                 description="只读 GET/HEAD，检查安全响应头与版本暴露；不发送攻击载荷",
                 entrypoint="", config={"probe": "http"}, enabled=True),
            dict(tool_key="tcp_port_probe", name="TCP 连通性探测",
                 category="passive_analysis", kind="builtin",
                 description="对授权资产指定端口做 TCP 连接与 banner 读取",
                 entrypoint="", config={"probe": "tcp"}, enabled=True),
            dict(tool_key="nuclei", name="Nuclei 模板扫描",
                 category="defensive_assessment", kind="binary",
                 description="需在宿主机安装 nuclei；未安装时执行返回 TOOL_NOT_INSTALLED",
                 entrypoint="nuclei", config={"templates_dir": ""}, enabled=True),
            dict(tool_key="ffuf", name="FFUF 路径枚举",
                 category="passive_analysis", kind="binary",
                 description="需安装 ffuf 并配置授权字典；未安装时明确失败",
                 entrypoint="ffuf", config={"wordlist_path": ""}, enabled=True),
            dict(tool_key="custom_script_probe", name="自定义脚本探针（示例）",
                 category="configuration_review", kind="script",
                 description="Python 脚本，JSON stdin/stdout，超时与最小环境变量",
                 entrypoint="custom_probe_demo.py", config={}, enabled=True),
        ]
        for item in tools:
            db.add(RegisteredTool(organization_id=org.id, **item))

        # 模型供应商仅在真实配置存在时登记，避免出现“看似可用”的空配置
        if settings.model_gateway_base_url:
            provider = ModelProvider(
                organization_id=org.id, name="OpenAI 兼容网关", provider_type="openai_compatible",
                base_url=settings.model_gateway_base_url, enabled=True,
                description="由环境变量注入，密钥不落库",
            )
            db.add(provider)
            await db.flush()
            db.add(ModelConfig(organization_id=org.id, provider_id=provider.id,
                               model_name=settings.model_gateway_model, model_type="chat",
                               enabled=True, context_window=128000))
        if settings.ollama_base_url:
            provider = ModelProvider(
                organization_id=org.id, name="Ollama 本地推理", provider_type="ollama",
                base_url=settings.ollama_base_url, enabled=True,
                description="本地/内网 Ollama，embedding 亦在此完成",
            )
            db.add(provider)
            await db.flush()
            db.add(ModelConfig(organization_id=org.id, provider_id=provider.id,
                               model_name=settings.ollama_chat_model, model_type="chat",
                               enabled=True, context_window=32768))
            db.add(ModelConfig(organization_id=org.id, provider_id=provider.id,
                               model_name=settings.ollama_embedding_model, model_type="embedding",
                               enabled=True, context_window=8192))

        await db.commit()
