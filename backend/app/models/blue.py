"""blue Schema：风险、修复、复测、风险状态历史。"""
from datetime import datetime
from typing import Optional

from sqlalchemy import String, DateTime, JSON, ForeignKey, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin

RISK_SEVERITIES = {"info", "low", "medium", "high", "critical"}
RISK_STATUSES = {"open", "acknowledged", "in_remediation", "retesting", "resolved", "reopened", "closed"}
REMEDIATION_STATUSES = {"pending", "assigned", "in_progress", "pending_retest", "completed", "cannot_fix", "reopened"}
RETEST_STATUSES = {"pending", "approved", "running", "passed", "failed", "cancelled"}


class RiskRecord(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "risk_records"
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    category: Mapped[str] = mapped_column(String(40), default="configuration")
    asset_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(40), default="approved_assessment")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    # 蓝方可见的脱敏快照；不保存红方内部规划/凭据/原始环境数据
    summary_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)


class RemediationRecord(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "remediation_records"
    risk_id: Mapped[str] = mapped_column(ForeignKey("risk_records.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    assignee_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    steps: Mapped[list] = mapped_column(JSON, default=list)
    residual_risk: Mapped[str] = mapped_column(Text, default="")
    due_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RetestRecord(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "retest_records"
    risk_id: Mapped[str] = mapped_column(ForeignKey("risk_records.id"), nullable=False, index=True)
    remediation_id: Mapped[Optional[str]] = mapped_column(ForeignKey("remediation_records.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    conclusion: Mapped[str] = mapped_column(String(20), default="")  # passed / failed
    result_summary: Mapped[str] = mapped_column(Text, default="")
    residual_risk: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    approver_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    submitted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RiskStatusHistory(UUIDMixin, OrgMixin, Base):
    __tablename__ = "risk_status_history"
    risk_id: Mapped[str] = mapped_column(ForeignKey("risk_records.id"), nullable=False, index=True)
    previous_status: Mapped[str] = mapped_column(String(20), default="")
    current_status: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
