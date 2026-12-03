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
    app_version: str = "1.0.0"
    api_version: str = "v1"
    timezone: str = "UTC"
    data_residence_region: str = Field(default="local", description="数据驻留区域标识，生产按合规评估填写")

    # 数据库：生产 PostgreSQL；本地开发/演示默认 SQLite
    database_url: str = Field(
        default="sqlite+aiosqlite:///./security_platform.db",
        description="生产示例: postgresql+psycopg://app_user:SECRET@postgres:5432/security_platform",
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
    ollama_base_url: str = ""
    ollama_chat_model: str = "qwen2.5:7b"
    ollama_embedding_model: str = "bge-m3"
    embedding_dim: int = 256
    embedding_provider: str = Field(default="auto", description="auto / openai / ollama / local-hash")
    github_api_base_url: str = "https://api.github.com"
    github_token: str = Field(default="", description="GitHub PAT，只从密钥注入，日志禁止输出")
    github_max_repo_bytes: int = 80 * 1024 * 1024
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
    max_tool_output_bytes: int = 2 * 1024 * 1024
    allow_private_targets: bool = True  # 授权资产允许内网地址；目标仍必须命中授权白名单
    blocked_target_cidrs: List[str] = Field(
        default_factory=lambda: ["169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4"]
    )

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
