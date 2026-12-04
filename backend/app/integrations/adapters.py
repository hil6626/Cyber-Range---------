"""外部集成适配器：统一的可用性判定与降级行为。"""
from dataclasses import dataclass

from app.core.config import settings


@dataclass
class IntegrationStatus:
    name: str
    configured: bool
    healthy: bool
    detail: str


def redis_status() -> IntegrationStatus:
    if not settings.redis_url:
        return IntegrationStatus("redis", False, False, "未配置 REDIS_URL，缓存/协调能力降级")
    return IntegrationStatus("redis", True, False, "已配置，健康检查待 Worker/运行时验证")


def qdrant_status() -> IntegrationStatus:
    if not settings.qdrant_url:
        return IntegrationStatus("qdrant", False, False, "未配置 QDRANT_URL，向量检索降级")
    return IntegrationStatus("qdrant", True, False, "已配置，连通性待验证")


def neo4j_status() -> IntegrationStatus:
    if not settings.neo4j_uri:
        return IntegrationStatus("neo4j", False, False, "未配置 NEO4J_URI，关系图谱降级")
    return IntegrationStatus("neo4j", True, False, "已配置，连通性待验证")


def object_storage_status() -> IntegrationStatus:
    if not settings.s3_endpoint:
        return IntegrationStatus("s3", False, False, "未配置 S3_ENDPOINT，证据文件存储降级")
    return IntegrationStatus("s3", True, False, "已配置，连通性待验证")


def model_gateway_status() -> IntegrationStatus:
    if settings.model_gateway_base_url:
        return IntegrationStatus("model_gateway", True, False, "已配置，连通性待验证")
    if settings.ollama_base_url:
        return IntegrationStatus("model_gateway", True, False, "使用本机 Ollama 本地模型；连通性由模型中心探针验证")
    return IntegrationStatus("model_gateway", False, False, "未配置模型网关地址，模型调用不可用")


def github_status() -> IntegrationStatus:
    return IntegrationStatus("github", bool(settings.github_api_base_url), False,
                             "GitHub 出站受白名单与凭据引用控制；同步任务由知识 Worker 执行")
