"""audit / system Schema：审计日志、安全事件、配置、通知、备份记录。"""
from datetime import datetime
from typing import Optional

from sqlalchemy import String, DateTime, JSON, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin


class AuditLog(UUIDMixin, OrgMixin, Base):
    __tablename__ = "audit_logs"
    event_type: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    resource_type: Mapped[str] = mapped_column(String(40), default="")
    resource_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), default="")
    result: Mapped[str] = mapped_column(String(20), default="success")
    ip_address: Mapped[str] = mapped_column(String(64), default="REDACTED")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class SecurityEvent(UUIDMixin, OrgMixin, Base):
    __tablename__ = "security_events"
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SystemConfig(UUIDMixin, OrgMixin, Base):
    __tablename__ = "system_configs"
    config_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    config_value: Mapped[str] = mapped_column(Text, default="")
    value_type: Mapped[str] = mapped_column(String(20), default="string")
    updated_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class Notification(UUIDMixin, OrgMixin, Base):
    __tablename__ = "notifications"
    user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    type: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, default="")
    read: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class BackupRecord(UUIDMixin, OrgMixin, Base):
    __tablename__ = "backup_records"
    backup_type: Mapped[str] = mapped_column(String(30), default="full")
    status: Mapped[str] = mapped_column(String(20), default="pending")
    storage_ref: Mapped[str] = mapped_column(String(500), default="")
    size_bytes: Mapped[int] = mapped_column(default=0)
    checksum: Mapped[str] = mapped_column(String(64), default="")
    requested_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
