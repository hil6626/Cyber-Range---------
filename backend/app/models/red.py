"""red Schema：资产、服务、指纹、依赖、画像、Agent 规划/任务/事件、证据。"""
from datetime import datetime
from typing import Optional

from sqlalchemy import String, DateTime, JSON, ForeignKey, Integer, Text, Float
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin

# Agent 规划/任务状态机（对齐第二部分 22.1）
PLAN_STATUSES = {
    "draft", "planning", "awaiting_approval", "approved", "queued", "running",
    "reviewing", "completed", "rejected", "paused", "failed", "terminated", "cancelled",
}
TASK_STATUSES = {
    "pending", "queued", "running", "paused", "reviewing", "completed", "failed",
    "terminated", "cancelled",
}


class AssetGroup(UUIDMixin, OrgMixin, Base):
    __tablename__ = "asset_groups"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    parent_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    description: Mapped[str] = mapped_column(String(255), default="")


class Asset(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "assets"
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(160), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    asset_type: Mapped[str] = mapped_column(String(40), default="host")
    environment: Mapped[str] = mapped_column(String(30), default="internal")
    status: Mapped[str] = mapped_column(String(20), default="active")
    group_id: Mapped[Optional[str]] = mapped_column(ForeignKey("asset_groups.id"), nullable=True)
    criticality: Mapped[str] = mapped_column(String(20), default="medium")
    description: Mapped[str] = mapped_column(Text, default="")


class AssetService(UUIDMixin, OrgMixin, Base):
    __tablename__ = "asset_services"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(default=0)
    protocol: Mapped[str] = mapped_column(String(20), default="tcp")
    service_name: Mapped[str] = mapped_column(String(120), default="")
    version: Mapped[str] = mapped_column(String(60), default="")
    status: Mapped[str] = mapped_column(String(20), default="unknown")


class AssetFingerprint(UUIDMixin, OrgMixin, Base):
    __tablename__ = "asset_fingerprints"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False, index=True)
    component: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(60), default="")
    source: Mapped[str] = mapped_column(String(60), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)


class AssetDependency(UUIDMixin, OrgMixin, Base):
    __tablename__ = "asset_dependencies"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False, index=True)
    depends_on_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(40), default="connects")


class AssetProfile(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "asset_profiles"
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False, index=True)
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    risk_summary: Mapped[str] = mapped_column(Text, default="")
    verification_status: Mapped[str] = mapped_column(String(20), default="unverified")
    source: Mapped[str] = mapped_column(String(60), default="assessment")
    version: Mapped[int] = mapped_column(default=1)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class AgentPlan(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "agent_plans"
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    objective: Mapped[str] = mapped_column(Text, default="")
    task_type: Mapped[str] = mapped_column(String(40), default="defensive_assessment")
    asset_ids: Mapped[list] = mapped_column(JSON, default=list)
    authorization_version: Mapped[int] = mapped_column(default=1)
    risk_level: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(30), default="draft", index=True)
    constraints: Mapped[dict] = mapped_column(JSON, default=dict)
    knowledge_refs: Mapped[list] = mapped_column(JSON, default=list)
    version: Mapped[int] = mapped_column(default=1)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rejected_reason: Mapped[str] = mapped_column(Text, default="")
    expired_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentPlanVersion(UUIDMixin, OrgMixin, Base):
    __tablename__ = "agent_plan_versions"
    plan_id: Mapped[str] = mapped_column(ForeignKey("agent_plans.id"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(default=1)
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    change_note: Mapped[str] = mapped_column(String(255), default="")


class AgentTask(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "agent_tasks"
    plan_id: Mapped[str] = mapped_column(ForeignKey("agent_plans.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    task_type: Mapped[str] = mapped_column(String(40), default="configuration_review")
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    constraints: Mapped[dict] = mapped_column(JSON, default=dict)
    parent_task_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    task_params: Mapped[dict] = mapped_column(JSON, default=dict)
    knowledge_refs: Mapped[list] = mapped_column(JSON, default=list)
    tool_ref: Mapped[dict] = mapped_column(JSON, default=dict)
    prune_reason: Mapped[str] = mapped_column(Text, default="")
    lease_owner: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    attempt_count: Mapped[int] = mapped_column(default=0)
    max_attempts: Mapped[int] = mapped_column(default=3)
    heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[int] = mapped_column(default=1)


class AgentTaskDependency(Base):
    __tablename__ = "agent_task_dependencies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4().hex)
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_tasks.id"), nullable=False, index=True)
    depends_on_task_id: Mapped[str] = mapped_column(ForeignKey("agent_tasks.id"), nullable=False)


class AgentTaskEvent(UUIDMixin, OrgMixin, Base):
    __tablename__ = "agent_task_events"
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_tasks.id"), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    previous_status: Mapped[str] = mapped_column(String(20), default="")
    current_status: Mapped[str] = mapped_column(String(20), default="")
    actor_type: Mapped[str] = mapped_column(String(20), default="user")
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AgentFeedback(UUIDMixin, OrgMixin, Base):
    __tablename__ = "agent_feedback"
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_tasks.id"), nullable=False, index=True)
    feedback_type: Mapped[str] = mapped_column(String(30), default="execution_result")
    result: Mapped[str] = mapped_column(String(20), default="completed")
    summary: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class EvidenceRecord(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "evidence_records"
    source_type: Mapped[str] = mapped_column(String(40), default="configuration_review")
    source_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    asset_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    evidence_type: Mapped[str] = mapped_column(String(20), default="json")
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    classification: Mapped[str] = mapped_column(String(20), default="internal")
    metadata_: Mapped[dict] = mapped_column(JSON, default=dict)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    file_size: Mapped[int] = mapped_column(default=0)
    mime_type: Mapped[str] = mapped_column(String(80), default="")
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    verify_status: Mapped[str] = mapped_column(String(20), default="unverified")
    archived: Mapped[bool] = mapped_column(default=False)


class EvidenceFile(UUIDMixin, OrgMixin, Base):
    __tablename__ = "evidence_files"
    evidence_record_id: Mapped[str] = mapped_column(ForeignKey("evidence_records.id"), nullable=False, index=True)
    storage_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    file_name: Mapped[str] = mapped_column(String(200), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size_bytes: Mapped[int] = mapped_column(default=0)
    mime_type: Mapped[str] = mapped_column(String(80), default="")
