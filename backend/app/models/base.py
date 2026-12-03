"""ORM 基类与通用列混入。

主键统一 UUID（字符串存储，兼容 SQLite 本地演示与 PostgreSQL 生产）；
时间统一带时区；组织级业务表保留 organization_id。
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import String, DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class UUIDMixin:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class OrgMixin:
    organization_id: Mapped[str] = mapped_column(String(36), index=True, nullable=True)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
