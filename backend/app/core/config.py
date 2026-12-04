"""运行配置：敏感值来自环境变量，不在代码中写入明文密钥。

所有能力都遵循“未配置即显式降级/不可用”的原则：
外部服务（Qdrant/Neo4j/Redis/S3/模型网关/GitHub）未配置时，调用方必须得到
明确的不可用结果，而不是伪造成功。
"""
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="development", description="development / staging / production")
    app_name: str = "Security AI Management Platform"
    app_version: str = "1.1.3"
    api_version: str = "v1"
    timezone: str = "UTC"
    data_residence_region: str = Field(default="local", description="数据驻留区域标识，生产按合规评估填写")
    jurisdiction_code: str = Field(
        default="generic",
        description="启用的国家/地区运行规则 profile；仅作可配置模板，不构成法律意见",
    )
    credential_encryption_key: str = Field(
        default="",
        description="凭据保险箱主密钥；生产必须由 KMS/密钥管理注入，不能与 JWT 密钥共用",
    )
    allow_external_source_code_egress: bool = Field(
        default=False,
        description="是否允许把源码/代码片段发送到非本地模型；默认关闭，且仍受区域规则二次约束",
    )

    # 数据库：生产 PostgreSQL；本地开发/演示默认 SQLite
    database_url: str = Field(
        default="sqlite+aiosqlite:///./security_platform.db",
        description="生产示例: postgresql+psycopg://app_user:SECRET@postgres:5432/security_platform",
    )
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout: int = 30
    db_pool_recycle_seconds: int = 1800
    connector_blocked_cidrs: str = Field(
        default="169.254.0.0/16,127.0.0.0/8,::1/128,fe80::/10,fd00:ec2::254/128",
        description="连接器出站禁止网段（云元数据/回环/链路本地）；内部 SIEM 网段需显式放行",
    )
    redis_url: str = Field(default="", description="留空则 Redis 能力降级为不可用")

    # 认证
    jwt_secret_key: str = Field(
        default="dev-only-change-me-in-production",
        description="生产必须由密钥管理注入；开发默认值仅用于本地演示",
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_seconds: int = 900
    refresh_token_expire_seconds: int = 604800

    # 安全种子账号（仅本地初始化用；生产首次登录必须改密）
    seed_admin_username: str = "admin"
    seed_admin_password: str = "Admin@123456"
    # 生产首次启动引导管理员：空密码则不创建；已有组织时不会重复创建
    bootstrap_admin_username: str = Field(default="", description="生产引导管理员用户名")
    bootstrap_admin_password: str = Field(default="", description="生产引导管理员初始密码，首次登录后必须改密")

    # CORS：生产使用明确白名单，禁止 * 配合凭据
    cors_origins: List[str] = Field(default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"])

    # 本地存储根目录（证据、报告、备份、向量索引、源码临时目录）
    storage_root: str = Field(default="./storage", description="证据/报告/备份/向量索引本地根目录")
    max_upload_bytes: int = 64 * 1024 * 1024
    evidence_immutable: bool = True

    # 外部集成（未配置时对应适配器返回未配置/不可用，不发起真实外部调用）
    model_gateway_base_url: str = ""
    model_gateway_api_key: str = ""
    model_gateway_model: str = "gpt-4o-mini"
    # 内嵌本地模型：默认连接本机 Ollama；启动时由运行时管理器拉起，未安装时显式降级
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_chat_model: str = "qwen2.5:3b"
    # 向量模型默认留空：现有知识库为 256 维本地索引，启用 Ollama embedding 前必须重建索引，
    # 避免 768/1024 维向量与历史 256 维数据混用导致检索分数全部为 0。
    ollama_embedding_model: str = ""
    ollama_auto_start: bool = True
    ollama_binary: str = Field(default="", description="自定义 ollama.exe 路径；留空自动探测")
    ollama_models_dir: str = Field(default="", description="自定义模型目录；留空沿用 Ollama 默认目录")
    ollama_timeout_seconds: int = 180
    embedding_dim: int = 256
    embedding_provider: str = Field(default="auto", description="auto / openai / ollama / local-hash")
    # 外部 embedding 会把代码切片/查询文本发到第三方；默认禁止，未显式开启时回退本地
    allow_external_embedding_egress: bool = False
    github_api_base_url: str = "https://api.github.com"
    github_token: str = Field(default="", description="GitHub PAT，只从密钥注入，日志禁止输出")
    nvd_api_key: str = Field(default="", description="NVD API Key；未配置时匿名访问，速率更低")
    github_max_repo_bytes: int = 80 * 1024 * 1024
    # OSV 公共漏洞库：只发送包名/版本/生态，不发送源码；默认关闭，开启前确认区域网络策略
    osv_lookup_enabled: bool = False
    osv_api_url: str = "https://api.osv.dev/v1"
    qdrant_url: str = ""
    qdrant_api_key: str = ""
    qdrant_collection: str = "knowledge_chunks"
    neo4j_uri: str = ""
    neo4j_user: str = ""
    neo4j_password: str = ""
    s3_endpoint: str = ""
    s3_bucket: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""
    s3_quarantine_retention_days: int = 30
    s3_evidence_retention_days: int = 365
    # PostgreSQL 恢复演练目标库：必须是独立空库，禁止与 DATABASE_URL 相同；
    # 应用内只恢复到该库做校验，不覆盖生产主库。留空则 PG 恢复演练显示为未配置。
    backup_restore_database_url: str = Field(
        default="",
        description="PG 恢复演练目标库连接串（独立空库，不得与 DATABASE_URL 相同）",
    )
    sandbox_orchestrator_url: str = ""

    # Agent / 执行器边界（代码级熔断开关，可由系统配置页覆盖为更严格值）
    automation_enabled: bool = True
    planner_enabled: bool = True
    auto_retry_enabled: bool = True
    lateral_move_enabled: bool = False  # 平台边界：不提供横向移动执行能力，硬编码关闭
    auto_sample_enabled: bool = False
    auto_execute_confidence: float = 0.7
    manual_review_confidence: float = 0.4
    max_global_concurrency: int = 4
    max_target_concurrency: int = 2
    max_target_rps: int = 5
    task_lease_seconds: int = 120
    task_heartbeat_seconds: int = 30
    task_timeout_seconds: int = 60
    scheduler_poll_seconds: int = 3
    execution_worker_enabled: bool = True
    execution_worker_id: str = ""
    execution_poll_seconds: int = 3
    plan_queue_lease_seconds: int = 180
    plan_queue_heartbeat_seconds: int = 30
    max_active_plans: int = 3
    ensemble_min_agreement: float = 0.66
    max_tool_output_bytes: int = 2 * 1024 * 1024
    allow_private_targets: bool = True  # 授权资产允许内网地址；目标仍必须命中授权白名单
    blocked_target_cidrs: List[str] = Field(
        default_factory=lambda: ["169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4"]
    )
    # 知识源自动同步巡检（仅本地定时拉取，失败只写本地任务日志）
    knowledge_auto_sync_worker: bool = True

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def storage_path(self) -> Path:
        return Path(self.storage_root).resolve()

    @property
    def evidence_path(self) -> Path:
        return self.storage_path / "evidence"

    @property
    def report_path(self) -> Path:
        return self.storage_path / "reports"

    @property
    def backup_path(self) -> Path:
        return self.storage_path / "backups"

    @property
    def vector_path(self) -> Path:
        return self.storage_path / "vectors"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

