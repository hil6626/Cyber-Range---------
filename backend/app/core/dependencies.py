"""请求依赖：当前身份解析、RBAC 校验、租户上下文。"""
from typing import Optional

from fastapi import Depends, Header
from jwt.exceptions import PyJWTError as JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db, set_tenant_context
from app.core.exceptions import auth_invalid_token, permission_denied
from app.core.security import decode_token, parse_bearer
from app.models.core import User
from app.services import permission_service


async def get_current_principal(
    authorization: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """解析 Access Token 并从服务端重新加载角色/权限（不信任 Token 内声明）。"""
    token = parse_bearer(authorization)
    if not token:
        raise auth_invalid_token("缺少认证凭据")
    try:
        payload = decode_token(token)
    except JWTError as exc:
        raise auth_invalid_token("Token 无效或已过期") from exc
    if payload.get("type") != "access":
        raise auth_invalid_token("Token 类型错误")

    user_id = payload.get("sub")
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or user.status != "active":
        raise auth_invalid_token("账号不可用或已禁用")

    roles = await permission_service.load_user_roles(db, user.id)
    permissions = await permission_service.load_user_permissions(db, user.id)
    # 身份确认后绑定租户上下文：后续查询与写入受 PG 事务级 RLS 约束
    await set_tenant_context(db, user.organization_id)
    return {
        "user": user,
        "user_id": user.id,
        "organization_id": user.organization_id,
        "roles": roles,
        "permissions": permissions,
    }


async def get_tenant_db(
    principal: dict = Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
) -> AsyncSession:
    """在同一事务内设置组织上下文；PG 下用于 RLS。"""
    await set_tenant_context(db, principal["organization_id"])
    return db
