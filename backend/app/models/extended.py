"""扩展 Schema：外部连接器、多源情报、RAG 评估、多模型分析、运营告警与供应链。

设计原则：
- 所有外部集成都有显式状态、错误、时间戳与凭据引用，不把“接口可返回”当成生产可用；
- 知识条目与 GitHub 源码文档分开存储，但统一进入审核/检索；
- 评估、分析和告警结果保留原始证据，便于复现与审计。
"""
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin


class ExternalConnector(UUIDMixin, TimestampMixin, OrgMixin, Base):
    """统一外部连接器注册表：API / 进程 / 数据源。"""
    __tablename__ = "external_connectors"
    __table_args__ = (UniqueConstraint("organization_id", "connector_key", name="uq_connector_org_key"),)
    connector_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    connector_type: Mapped[str] = mapped_column(String(20), default="api")  # api/process/data/native
    vendor: Mapped[str] = mapped_column(String(80), default="")
    version: Mapped[str] = mapped_column(String(40), default="")
    base_url: Mapped[str] = mapped_column(String(500), default="")
    health_path: Mapped[str] = mapped_column(String(200), default="/health")
    auth_type: Mapped[str] = mapped_column(String(20), default="none")  # none/bearer/api_key/basic
    credential_ref: Mapped[str] = mapped_column(String(160), default="")
    required_permissions: Mapped[list] = mapped_column(JSON, default=list)
    supported_operations: Mapped[list] = mapped_column(JSON, default=list)
    input_schema: Mapped[dict] = mapped_column(JSON, default=dict)
    output_schema: Mapped[dict] = mapped_column(JSON, default=dict)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=30)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=30)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(20), default="unknown")
    last_health_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class ConnectorExecution(UUIDMixin, OrgMixin, Base):
    __tablename__ = "connector_executions"
    connector_id: Mapped[str] = mapped_column(ForeignKey("external_connectors.id"), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(100), default="")
    request: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    http_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    response: Mapped[dict] = mapped_column(JSON, default=dict)
    normalized: Mapped[dict] = mapped_column(JSON, default=dict)
    evidence_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    error_code: Mapped[str] = mapped_column(String(80), default="")
    error_detail: Mapped[str] = mapped_column(Text, default="")
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class KnowledgeSource(UUIDMixin, TimestampMixin, OrgMixin, Base):
    """统一知识源：官方来源、许可证、同步模式、断点与健康状态。"""
    __tablename__ = "knowledge_sources"
    __table_args__ = (UniqueConstraint("organization_id", "source_key", name="uq_knowledge_source_org_key"),)
    source_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[str] = mapped_column(String(40), default="vulnerability")
    base_url: Mapped[str] = mapped_column(String(500), default="")
    auth_type: Mapped[str] = mapped_column(String(20), default="none")
    credential_ref: Mapped[str] = mapped_column(String(160), default="")
    sync_mode: Mapped[str] = mapped_column(String(20), default="incremental")  # full/incremental/query
    interval_minutes: Mapped[int] = mapped_column(Integer, default=1440)
    license: Mapped[str] = mapped_column(String(160), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(20), default="unknown")
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    source_version: Mapped[str] = mapped_column(String(80), default="")
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class KnowledgeItem(UUIDMixin, TimestampMixin, OrgMixin, Base):
    """跨来源标准化知识条目；审核通过后才进入 RAG 检索与向量索引。"""
    __tablename__ = "knowledge_items"
    __table_args__ = (UniqueConstraint("organization_id", "source_id", "external_id",
                                       name="uq_knowledge_item_source_external"),)
    source_id: Mapped[str] = mapped_column(ForeignKey("knowledge_sources.id"), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    item_type: Mapped[str] = mapped_column(String(40), default="vulnerability", index=True)
    title: Mapped[str] = mapped_column(String(500), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(800), default="")
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    source_version: Mapped[str] = mapped_column(String(80), default="")
    content_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    review_status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    license: Mapped[str] = mapped_column(String(160), default="")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    cve_ids: Mapped[list] = mapped_column(JSON, default=list)
    cwe_ids: Mapped[list] = mapped_column(JSON, default=list)
    cpe: Mapped[list] = mapped_column(JSON, default=list)
    affected: Mapped[list] = mapped_column(JSON, default=list)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    index_status: Mapped[str] = mapped_column(String(20), default="not_indexed")
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class KnowledgeSyncRun(UUIDMixin, OrgMixin, Base):
    __tablename__ = "knowledge_sync_runs"
    source_id: Mapped[str] = mapped_column(ForeignKey("knowledge_sources.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    mode: Mapped[str] = mapped_column(String(20), default="incremental")
    fetched: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[int] = mapped_column(Integer, default=0)
    updated: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    checkpoint_before: Mapped[dict] = mapped_column(JSON, default=dict)
    checkpoint_after: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RagEvalCase(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "rag_eval_cases"
    __table_args__ = (UniqueConstraint("organization_id", "case_key", name="uq_rag_eval_case_org_key"),)
    case_key: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(40), default="keyword")
    question: Mapped[str] = mapped_column(Text, nullable=False)
    expected_source: Mapped[str] = mapped_column(String(80), default="")
    expected_terms: Mapped[list] = mapped_column(JSON, default=list)
    forbidden_terms: Mapped[list] = mapped_column(JSON, default=list)
    must_cite: Mapped[bool] = mapped_column(Boolean, default=True)
    max_age_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    top_k: Mapped[int] = mapped_column(Integer, default=10)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    notes: Mapped[str] = mapped_column(Text, default="")


class RagEvalRun(UUIDMixin, OrgMixin, Base):
    __tablename__ = "rag_eval_runs"
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    total: Mapped[int] = mapped_column(Integer, default=0)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    recall_at_k: Mapped[float] = mapped_column(Float, default=0.0)
    citation_accuracy: Mapped[float] = mapped_column(Float, default=0.0)
    stale_recognition: Mapped[float] = mapped_column(Float, default=0.0)
    tenant_leak: Mapped[int] = mapped_column(Integer, default=0)
    unsupported_answers: Mapped[int] = mapped_column(Integer, default=0)
    degraded_runs: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[list] = mapped_column(JSON, default=list)
    thresholds: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AIAnalysisRun(UUIDMixin, OrgMixin, Base):
    __tablename__ = "ai_analysis_runs"
    mode: Mapped[str] = mapped_column(String(20), default="single")  # single/multi/consensus/review
    task_type: Mapped[str] = mapped_column(String(60), default="security_analysis")
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    input_hash: Mapped[str] = mapped_column(String(64), default="")
    question: Mapped[str] = mapped_column(Text, default="")
    consensus_score: Mapped[float] = mapped_column(Float, default=0.0)
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    summary: Mapped[str] = mapped_column(Text, default="")
    citations: Mapped[list] = mapped_column(JSON, default=list)
    results: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AIAnalysisResult(UUIDMixin, OrgMixin, Base):
    __tablename__ = "ai_analysis_results"
    run_id: Mapped[str] = mapped_column(ForeignKey("ai_analysis_runs.id"), nullable=False, index=True)
    model_id: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(20), default="success")
    output: Mapped[dict] = mapped_column(JSON, default=dict)
    normalized: Mapped[dict] = mapped_column(JSON, default=dict)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PlatformAlert(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "platform_alerts"
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)  # critical/high/medium/low
    source: Mapped[str] = mapped_column(String(80), default="", index=True)
    alert_key: Mapped[str] = mapped_column(String(160), default="", index=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str] = mapped_column(Text, default="")


class SupplyChainComponent(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "supply_chain_components"
    __table_args__ = (UniqueConstraint("organization_id", "component_key", name="uq_supply_chain_org_key"),)
    component_key: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    component_type: Mapped[str] = mapped_column(String(30), default="tool")  # tool/library/image/model
    vendor: Mapped[str] = mapped_column(String(120), default="")
    version: Mapped[str] = mapped_column(String(80), default="")
    latest_version: Mapped[str] = mapped_column(String(80), default="")
    homepage: Mapped[str] = mapped_column(String(500), default="")
    download_url: Mapped[str] = mapped_column(String(500), default="")
    repository_url: Mapped[str] = mapped_column(String(500), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    license: Mapped[str] = mapped_column(String(120), default="")
    dependencies: Mapped[list] = mapped_column(JSON, default=list)
    supported_os: Mapped[list] = mapped_column(JSON, default=list)
    required_privileges: Mapped[list] = mapped_column(JSON, default=list)
    risk_level: Mapped[str] = mapped_column(String(20), default="medium")
    install_status: Mapped[str] = mapped_column(String(20), default="not_installed")
    update_status: Mapped[str] = mapped_column(String(20), default="unknown")
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
