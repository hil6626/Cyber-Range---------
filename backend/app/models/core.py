"""core Schema：组织、用户、角色、权限、会话、凭据元数据、授权记录。"""
from datetime import datetime
from typing import Optional

from sqlalchemy import String, DateTime, JSON, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDMixin, TimestampMixin, OrgMixin


class Organization(UUIDMixin, TimestampMixin, Base):
    __tablename__ = "organizations"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(20), default="active")


class User(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "users"
    username: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    email: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active / disabled
    token_version: Mapped[int] = mapped_column(default=1)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Role(UUIDMixin, OrgMixin, Base):
    __tablename__ = "roles"
    role_key: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="")
    is_system: Mapped[bool] = mapped_column(default=False)


class Permission(UUIDMixin, Base):
    __tablename__ = "permissions"
    permission_key: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    module: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), default="")


class UserRole(Base):
    __tablename__ = "user_roles"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4().hex)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), nullable=False)
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_user_role"),)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4().hex)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), nullable=False, index=True)
    permission_key: Mapped[str] = mapped_column(String(80), nullable=False)
    __table_args__ = (UniqueConstraint("role_id", "permission_key", name="uq_role_permission"),)


class LoginSession(UUIDMixin, OrgMixin, Base):
    __tablename__ = "login_sessions"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    refresh_token_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active / revoked
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    device_info: Mapped[str] = mapped_column(String(255), default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ApiCredential(UUIDMixin, OrgMixin, Base):
    __tablename__ = "api_credentials"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)  # github / model / s3
    credential_ref: Mapped[str] = mapped_column(String(255), nullable=False)  # 仅存引用，不存明文
    status: Mapped[str] = mapped_column(String(20), default="active")


class AuthorizationRecord(UUIDMixin, TimestampMixin, OrgMixin, Base):
    __tablename__ = "authorization_records"
    asset_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    authorized_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active / revoked / expired
    authorization_version: Mapped[int] = mapped_column(default=1)
    operation_scope: Mapped[list] = mapped_column(JSON, default=list)
    valid_from: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthorizationScope(UUIDMixin, Base):
    __tablename__ = "authorization_scopes"
    authorization_record_id: Mapped[str] = mapped_column(ForeignKey("authorization_records.id"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    scope_type: Mapped[str] = mapped_column(String(30), default="asset")
