"""运行配置：敏感值来自环境变量，不在代码中写入明文密钥。"""
from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="development", description="development / staging / production")
    app_name: str = "Security AI Management Platform"
    app_version: str = "0.1.0"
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

    # 外部集成开关（未配置时对应适配器返回未配置/不可用，不发起真实外部调用）
    model_gateway_base_url: str = ""
    github_api_base_url: str = "https://api.github.com"
    qdrant_url: str = ""
    neo4j_uri: str = ""
    neo4j_user: str = ""
    neo4j_password: str = ""
    s3_endpoint: str = ""
    s3_bucket: str = ""
    s3_access_key: str = ""
    s3_secret_key: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
