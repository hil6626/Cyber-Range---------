"""ai Schema：模型供应商/配置/调用记录、知识库、Agent 配置与经验。"""
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, String, DateTime, JSON, ForeignKey, Integer, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin


class ModelProvider(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "model_providers"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider_type: Mapped[str] = mapped_column(String(40), default="openai_compatible")
    base_url: Mapped[str] = mapped_column(String(255), default="")
    credential_ref: Mapped[str] = mapped_column(String(255), default="")
    data_residency_region: Mapped[str] = mapped_column(String(40), default="")
    egress_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(default=True)
    timeout_seconds: Mapped[int] = mapped_column(default=60)


class ModelConfig(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "model_configs"
    provider_id: Mapped[str] = mapped_column(ForeignKey("model_providers.id"), nullable=False)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    model_type: Mapped[str] = mapped_column(String(30), default="chat")
    max_context_tokens: Mapped[int] = mapped_column(default=32768)
    enabled: Mapped[bool] = mapped_column(default=True)
    data_classification: Mapped[str] = mapped_column(String(20), default="internal")  # internal/confidential/public


class ModelCallLog(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "model_call_logs"
    model_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    task_type: Mapped[str] = mapped_column(String(60), default="")
    input_tokens: Mapped[int] = mapped_column(default=0)
    output_tokens: Mapped[int] = mapped_column(default=0)
    duration_ms: Mapped[int] = mapped_column(default=0)
    result: Mapped[str] = mapped_column(String(20), default="success")
    failure_reason: Mapped[str] = mapped_column(String(255), default="")
    data_classification: Mapped[str] = mapped_column(String(20), default="internal")
    request_id: Mapped[str] = mapped_column(String(64), default="")


class KnowledgeRepository(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "knowledge_repositories"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(30), default="github")
    repository_url: Mapped[str] = mapped_column(String(255), nullable=False)
    branch: Mapped[str] = mapped_column(String(80), default="main")
    credential_ref: Mapped[str] = mapped_column(String(255), default="")
    sync_mode: Mapped[str] = mapped_column(String(20), default="incremental")
    enabled: Mapped[bool] = mapped_column(default=True)
    # 同步范围：逗号分隔的 glob（相对仓库路径）；留空表示使用全局支持的后缀
    file_include: Mapped[str] = mapped_column(String(500), default="")
    file_exclude: Mapped[str] = mapped_column(String(500), default="")
    max_depth: Mapped[int] = mapped_column(default=8)
    auto_sync: Mapped[bool] = mapped_column(default=False)
    sync_interval_hours: Mapped[int] = mapped_column(default=24)
    last_commit_sha: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(20), default="active")
    sync_status: Mapped[str] = mapped_column(String(20), default="idle")
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class KnowledgeDocument(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "knowledge_documents"
    repository_id: Mapped[str] = mapped_column(ForeignKey("knowledge_repositories.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    language: Mapped[str] = mapped_column(String(30), default="")
    content_hash: Mapped[str] = mapped_column(String(64), default="")
    review_status: Mapped[str] = mapped_column(String(20), default="pending")  # pending/approved/rejected/withdrawn
    version: Mapped[int] = mapped_column(default=1)
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    size_bytes: Mapped[int] = mapped_column(default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    extraction_mode: Mapped[str] = mapped_column(String(30), default="rule_based")


class SourceCodeChunk(UUIDMixin, OrgMixin, Base):
    __tablename__ = "source_code_chunks"
    document_id: Mapped[str] = mapped_column(ForeignKey("knowledge_documents.id"), nullable=False, index=True)
    start_line: Mapped[int] = mapped_column(default=0)
    end_line: Mapped[int] = mapped_column(default=0)
    snippet: Mapped[str] = mapped_column(Text, default="")
    embedding_ref: Mapped[str] = mapped_column(String(120), default="")


class KnowledgeEntity(UUIDMixin, OrgMixin, Base):
    __tablename__ = "knowledge_entities"
    document_id: Mapped[str] = mapped_column(ForeignKey("knowledge_documents.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(40), default="")
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    chunk_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class KnowledgeRelation(UUIDMixin, OrgMixin, Base):
    __tablename__ = "knowledge_relations"
    source_entity_id: Mapped[str] = mapped_column(ForeignKey("knowledge_entities.id"), nullable=False)
    target_entity_id: Mapped[str] = mapped_column(ForeignKey("knowledge_entities.id"), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(40), default="")


class KnowledgeReview(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "knowledge_reviews"
    document_id: Mapped[str] = mapped_column(ForeignKey("knowledge_documents.id"), nullable=False, index=True)
    reviewer_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    decision: Mapped[str] = mapped_column(String(20), default="pending")  # approved/rejected/request_changes
    comment: Mapped[str] = mapped_column(Text, default="")


class KnowledgeCandidate(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "knowledge_candidates"
    source_document_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    content: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="pending")


class AgentConfig(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "agent_configs"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="")
    constraints: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(default=True)
    version: Mapped[int] = mapped_column(default=1)


class RegisteredTool(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "registered_tools"
    tool_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(20), default="builtin")  # builtin / script
    entrypoint: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[bool] = mapped_column(default=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class AgentExperience(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "agent_experiences"
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(40), default="assessment")
    review_status: Mapped[str] = mapped_column(String(20), default="pending")
    applicable_scope: Mapped[str] = mapped_column(String(120), default="")
    source_plan_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
