"""认证服务：身份校验、会话建立、Token 签发与轮换。

安全约束：
- 密码 Argon2id 校验；失败响应不暴露账号是否存在；
- Refresh Token 支持撤销与轮换；重放旧 Token 时撤销关联会话；
- 日志/响应不记录密码与 Token 明文。
"""
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from jwt.exceptions import PyJWTError as JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from app.models.core import LoginSession, User
from app.services import permission_service


class AuthError(AppError):
    """认证类业务异常，由 AppError 统一处理器转换为标准 JSON 错误响应。"""


async def _find_user(db: AsyncSession, username: str, organization_id: Optional[str]) -> Optional[User]:
    stmt = select(User).where(User.username == username)
    if organization_id:
        stmt = stmt.where(User.organization_id == organization_id)
    result = await db.execute(stmt.limit(1))
    return result.scalar_one_or_none()


async def authenticate(
    db: AsyncSession,
    username: str,
    password: str,
    organization_id: Optional[str],
) -> Tuple[User, list[str], list[str]]:
    user = await _find_user(db, username, organization_id)
    # 统一失败响应，避免账号枚举
    if user is None or not verify_password(password, user.password_hash):
        raise AuthError("AUTH_INVALID_CREDENTIALS", "用户名或密码错误", 401)
    if user.status != "active":
        raise AuthError("AUTH_USER_DISABLED", "账号已禁用", 403)

    roles = await permission_service.load_user_roles(db, user.id)
    permissions = await permission_service.load_user_permissions(db, user.id)
    return user, roles, permissions


async def issue_session(
    db: AsyncSession,
    user: User,
    roles: list[str],
    permissions: list[str],
    ip_address: str = "REDACTED",
    device_info: str = "",
) -> dict:
    session_id = str(uuid.uuid4())
    refresh_token = create_refresh_token(user.id, user.token_version)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.refresh_token_expire_seconds)
    db.add(
        LoginSession(
            id=session_id,
            user_id=user.id,
            organization_id=user.organization_id,
            refresh_token_id=session_id,
            status="active",
            ip_address=ip_address,
            device_info=device_info,
            expires_at=expires_at,
        )
    )
    await db.commit()

    access_token = create_access_token(user.id, user.organization_id or "", roles, permissions)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": settings.access_token_expire_seconds,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "organization_id": user.organization_id,
            "roles": roles,
            "permissions": permissions,
        },
    }


async def rotate_refresh(db: AsyncSession, refresh_token: str) -> dict:
    """校验并轮换 Refresh Token；旧会话失效，重放已失效 Token 拒绝。"""
    try:
        payload = decode_token(refresh_token)
    except JWTError as exc:
        raise AuthError("AUTH_INVALID_TOKEN", "Refresh Token 无效", 401) from exc
    if payload.get("type") != "refresh":
        raise AuthError("AUTH_INVALID_TOKEN", "Token 类型错误", 401)

    user_id = payload.get("sub")
    token_version = payload.get("token_version")
    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalar_one_or_none()
    if user is None or user.status != "active":
        raise AuthError("AUTH_INVALID_TOKEN", "账号不可用", 401)
    if token_version != user.token_version:
        # 旧 Token 重放：撤销该用户全部活跃会话
        await db.execute(
            LoginSession.__table__.update()
            .where(LoginSession.user_id == user_id, LoginSession.status == "active")
            .values(status="revoked")
        )
        await db.commit()
        raise AuthError("AUTH_TOKEN_REUSED", "Token 已被使用，请重新登录", 401)

    # 撤销上一活跃会话（轮换）
    await db.execute(
        LoginSession.__table__.update()
        .where(LoginSession.user_id == user_id, LoginSession.status == "active")
        .values(status="revoked")
    )
    await db.commit()

    roles = await permission_service.load_user_roles(db, user.id)
    permissions = await permission_service.load_user_permissions(db, user.id)
    return await issue_session(db, user, roles, permissions)


async def revoke_session(db: AsyncSession, user_id: str) -> None:
    await db.execute(
        LoginSession.__table__.update()
        .where(LoginSession.user_id == user_id, LoginSession.status == "active")
        .values(status="revoked")
    )
    await db.commit()
