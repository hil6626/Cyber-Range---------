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
from app.models import ai, audit, blue, core, extended, red, system  # noqa: F401  注册全部 ORM 实体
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
    ("ai.knowledge.evaluate", "ai", "运行知识检索质量评估"),
    ("system.connectors.manage", "system", "管理外部安全连接器"),
    ("system.connectors.execute", "system", "执行外部连接器只读操作"),
    ("system.supplychain.manage", "system", "管理工具与依赖供应链"),
]

ROLE_PERMISSIONS = {
    "super_admin": [p[0] for p in PERMISSION_DICTIONARY],
    "ai_admin": ["ai.dashboard.read", "ai.models.manage", "ai.knowledge.read",
                 "ai.knowledge.sync", "ai.knowledge.evaluate", "ai.agent.configure",
                 "ai.source.search", "system.monitor.read", "system.notifications.read",
                 "system.connectors.manage", "system.connectors.execute"],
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
                "red.plans.read", "blue.risks.read", "system.connectors.execute"],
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
        await conn.run_sync(_sync_missing_columns)


def _sync_missing_columns(sync_conn) -> None:
    """为已有本地库补齐新增列（仅 ALTER ADD COLUMN，不改动/删除既有数据）。

    生产环境不使用该逻辑，结构变更以 Alembic 迁移为准。
    """
    from sqlalchemy import inspect, text

    inspector = inspect(sync_conn)
    for table in Base.metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue
        existing = {c["name"] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in existing:
                continue
            ddl = (f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" '
                   f"{column.type.compile(sync_conn.dialect)}")
            default = getattr(column.default, "arg", None) if column.default is not None else None
            if default is not None and not callable(default):
                if isinstance(default, bool):
                    ddl += f" DEFAULT {1 if default else 0}"
                elif isinstance(default, (int, float)):
                    ddl += f" DEFAULT {default}"
                elif isinstance(default, str):
                    ddl += " DEFAULT '" + default.replace("'", "''") + "'"
            sync_conn.execute(text(ddl))


async def ensure_capability_tools() -> None:
    """幂等补齐 v3 能力工具，兼容已初始化的本地库（不覆盖用户改过的配置）。"""
    async with AsyncSessionLocal() as db:
        org_ids = (await db.execute(select(Organization.id))).scalars().all()
        for org_id in org_ids:
            existing = set((await db.execute(
                select(RegisteredTool.tool_key).where(RegisteredTool.organization_id == org_id)
            )).scalars().all())
            for item in CAPABILITY_TOOL_DEFS:
                if item["tool_key"] in existing:
                    continue
                db.add(RegisteredTool(organization_id=org_id, **item))
        await db.commit()


async def ensure_ollama_provider() -> None:
    """幂等登记内嵌 Ollama 供应商与默认本地 chat 模型。

    只建立配置，不联网探测模型是否已下载；模型管理页会以真实 ``/api/tags`` 展示。
    """
    async with AsyncSessionLocal() as db:
        org_ids = (await db.execute(select(Organization.id))).scalars().all()
        for org_id in org_ids:
            provider = (await db.execute(
                select(ModelProvider).where(ModelProvider.organization_id == org_id,
                                            ModelProvider.provider_type == "ollama")
            )).scalars().first()
            if provider is None:
                provider = ModelProvider(
                    organization_id=org_id, name="本地 Ollama（内嵌）", provider_type="ollama",
                    base_url=settings.ollama_base_url, credential_ref="", enabled=True,
                    data_residency_region="local", egress_allowed=True,
                    timeout_seconds=max(60, settings.ollama_timeout_seconds),
                )
                db.add(provider)
                await db.flush()
            elif not provider.base_url:
                provider.base_url = settings.ollama_base_url
            # 本地 provider 不受外部外发规则限制，但显式标注便于审计与 UI 展示
            provider.data_residency_region = provider.data_residency_region or "local"
            provider.egress_allowed = True
            count = await db.scalar(select(func.count()).select_from(ModelConfig)
                                    .where(ModelConfig.provider_id == provider.id))
            if not count and settings.ollama_chat_model:
                db.add(ModelConfig(
                    organization_id=org_id, provider_id=provider.id,
                    model_name=settings.ollama_chat_model, model_type="chat",
                    max_context_tokens=32768, enabled=True, data_classification="internal",
                ))
        await db.commit()


CAPABILITY_TOOL_DEFS = [
    dict(tool_key="http_security_audit", name="Web 安全与认证检查",
         category="active_validation", kind="builtin",
         description="非破坏性检查安全响应头/CORS/Cookie/CSRF/未认证访问边界；最多 5 个请求",
         entrypoint="", config={"probe": "http_security"}, enabled=True),
    dict(tool_key="behavior_simulation", name="无害行为模拟",
         category="behavior_simulation", kind="builtin",
         description="DNS/TCP/HTTP/临时文件四类无害动作，产生可观测遥测；不驻留、不改目标",
         entrypoint="", config={"probe": "behavior"}, enabled=True),
    dict(tool_key="sample_static_analysis", name="样本静态分析",
         category="passive_analysis", kind="builtin",
         description="只读哈希/类型/PE 头/字符串/测试标记；在 storage/samples 内，不执行样本",
         entrypoint="", config={"probe": "sample"}, enabled=True),
    dict(tool_key="log_integrity_check", name="日志完整性校验",
         category="evidence_collection", kind="builtin",
         description="审计日志顺序 SHA-256 链与锚点比对，用于取证与篡改检测",
         entrypoint="", config={"probe": "audit"}, enabled=True),
    dict(tool_key="persistence_audit", name="持久化面只读审计",
         category="configuration_review", kind="builtin",
         description="只读枚举 Run/RunOnce、启动目录、自启服务与计划任务；不创建、不修改",
         entrypoint="", config={"probe": "persistence"}, enabled=True),
    dict(tool_key="network_posture", name="本机网络面基线",
         category="passive_analysis", kind="builtin",
         description="netstat 元数据聚合与 DNS 解析；不抓包、不还原 payload",
         entrypoint="", config={"probe": "netstat"}, enabled=True),
    dict(tool_key="credential_hygiene", name="凭据卫生与合成凭据",
         category="evidence_collection", kind="builtin",
         description="合成凭据生成、本机密码策略与存储目录明文密钥模式扫描（值脱敏）",
         entrypoint="", config={"probe": "credential"}, enabled=True),
    dict(tool_key="network_segment_check", name="网络分段有效性验证",
         category="active_validation", kind="builtin",
         description="对同组授权资产做 TCP 可达性矩阵，验证分段与访问控制；不做利用",
         entrypoint="", config={"probe": "segment"}, enabled=True),
    dict(tool_key="c2_simulation", name="C2 回环行为模拟",
         category="behavior_simulation", kind="builtin",
         description="本机回环模拟注册/心跳/任务队列/结果上报；无远程命令、无外部外联",
         entrypoint="", config={"probe": "c2sim"}, enabled=True),
    dict(tool_key="edr_telemetry", name="EDR 原生遥测评估",
         category="forensics", kind="builtin",
         description="只读查询 Windows 安全/Sysmon/Defender/PowerShell 事件通道与覆盖缺口",
         entrypoint="", config={"probe": "edr"}, enabled=True),
]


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
        )
        db.add(local_asset)
        await db.flush()
        db.add(AuthorizationRecord(
            organization_id=org.id, asset_id=local_asset.id, authorized_by=admin.id,
            status="active", authorization_version=1,
            operation_scope=["configuration_review", "passive_analysis", "evidence_collection",
                             "active_validation", "behavior_simulation"],
            valid_from=datetime.now(timezone.utc), expires_at=None,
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
            dict(tool_key="http_security_audit", name="Web 安全与认证检查",
                 category="active_validation", kind="builtin",
                 description="非破坏性检查安全响应头/CORS/Cookie/CSRF/未认证访问边界；最多 5 个请求",
                 entrypoint="", config={"probe": "http_security"}, enabled=True),
            dict(tool_key="behavior_simulation", name="无害行为模拟",
                 category="behavior_simulation", kind="builtin",
                 description="DNS/TCP/HTTP/临时文件四类无害动作，产生可观测遥测；不驻留、不改目标",
                 entrypoint="", config={"probe": "behavior"}, enabled=True),
            dict(tool_key="sample_static_analysis", name="样本静态分析",
                 category="passive_analysis", kind="builtin",
                 description="只读哈希/类型/PE 头/字符串/测试标记；在 storage/samples 内，不执行样本",
                 entrypoint="", config={"probe": "sample"}, enabled=True),
            dict(tool_key="log_integrity_check", name="日志完整性校验",
                 category="evidence_collection", kind="builtin",
                 description="审计日志顺序 SHA-256 链与锚点比对，用于取证与篡改检测",
                 entrypoint="", config={"probe": "audit"}, enabled=True),
        ]
        for item in tools:
            db.add(RegisteredTool(organization_id=org.id, **item))

        # 模型供应商仅在真实配置存在时登记，避免出现“看似可用”的空配置
        if settings.model_gateway_base_url:
            provider = ModelProvider(
                organization_id=org.id, name="OpenAI 兼容网关", provider_type="openai_compatible",
                base_url=settings.model_gateway_base_url, enabled=True,
            )
            db.add(provider)
            await db.flush()
            db.add(ModelConfig(organization_id=org.id, provider_id=provider.id,
                               model_name=settings.model_gateway_model, model_type="chat",
                               enabled=True, max_context_tokens=128000))
        # 本地 Ollama 由 ensure_ollama_provider 幂等登记，避免空配置或重复供应商

        await db.commit()


async def bootstrap_production() -> dict:
    """生产首次启动只创建组织、权限、角色与引导管理员，不创建演示资产/授权。"""
    async with AsyncSessionLocal() as db:
        org = (await db.execute(select(Organization).limit(1))).scalar_one_or_none()
        if org is not None:
            return {"created": False, "reason": "organization_exists"}
        password = settings.bootstrap_admin_password
        if not password or len(password) < 12:
            raise RuntimeError("生产库为空，必须设置长度≥12的 BOOTSTRAP_ADMIN_PASSWORD 创建首个管理员")
        username = (settings.bootstrap_admin_username or "admin").strip()
        org = Organization(name="默认组织", slug="default-org", status="active")
        db.add(org)
        await db.flush()
        permission_objs: dict[str, Permission] = {}
        for key, module, desc in PERMISSION_DICTIONARY:
            p = Permission(permission_key=key, module=module, description=desc)
            db.add(p)
            permission_objs[key] = p
        await db.flush()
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
        admin = User(organization_id=org.id, username=username,
                     display_name="System Administrator",
                     password_hash=hash_password(password), status="active")
        db.add(admin)
        await db.flush()
        db.add(UserRole(user_id=admin.id, role_id=role_objs["super_admin"].id))
        await db.commit()
        return {"created": True, "organization_id": org.id, "username": username,
                "must_change_password": True}

