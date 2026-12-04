"""身份认证 API：登录、刷新、登出、当前用户、改密与会话管理。"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.core.security import hash_password, verify_password
from app.models.core import LoginSession, User
from app.schemas.auth import LoginRequest, RefreshRequest, TokenData, UserInfo
from app.services import auth_service, audit_service

router = APIRouter(prefix="/auth", tags=["身份认证"])


class ChangePasswordRequest(BaseModel):
    old_password: str = Field(min_length=1)
    new_password: str = Field(min_length=10, max_length=128)


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    x_request_id: str | None = Header(default=None),
):
    user, roles, permissions = await auth_service.authenticate(
        db, payload.username, payload.password, payload.organization_id
    )
    session = await auth_service.issue_session(
        db, user, roles, permissions,
        ip_address=request.client.host if request.client else "REDACTED",
    )
    await audit_service.record(
        db, user.organization_id, user.id, "auth.login", "user", user.id,
        x_request_id or "", "success",
    )
    await db.commit()
    return ok(TokenData(**session).model_dump(), request_id=x_request_id)


@router.post("/refresh")
async def refresh(payload: RefreshRequest, db: AsyncSession = Depends(get_db),
                  x_request_id: str | None = Header(default=None)):
    session = await auth_service.rotate_refresh(db, payload.refresh_token)
    return ok(TokenData(**session).model_dump(), code="OK", message="会话已轮换", request_id=x_request_id)


@router.post("/logout")
async def logout(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db),
                 x_request_id: str | None = Header(default=None)):
    await auth_service.revoke_session(db, principal["user_id"])
    await audit_service.record(
        db, principal["organization_id"], principal["user_id"], "auth.logout",
        "user", principal["user_id"], x_request_id or "", "success",
    )
    await db.commit()
    return ok({"logged_out": True}, request_id=x_request_id)


@router.get("/me")
async def me(principal: dict = Depends(get_current_principal)):
    user: User = principal["user"]
    return ok(UserInfo(
        id=user.id, username=user.username, display_name=user.display_name,
        organization_id=user.organization_id, roles=principal["roles"],
        permissions=principal["permissions"],
    ).model_dump())


@router.post("/change-password")
async def change_password(payload: ChangePasswordRequest,
                          principal: dict = Depends(get_current_principal),
                          db: AsyncSession = Depends(get_db)):
    user: User = principal["user"]
    if not verify_password(payload.old_password, user.password_hash):
        from app.core.exceptions import validation_error
        raise validation_error("原密码不正确")
    user.password_hash = hash_password(payload.new_password)
    user.token_version += 1
    await db.execute(
        update(LoginSession).where(LoginSession.user_id == user.id,
                                   LoginSession.status == "active")
        .values(status="revoked")
    )
    await db.commit()
    return ok({"changed": True}, message="密码已更新，所有会话已失效，请重新登录")


@router.get("/sessions")
async def list_sessions(principal: dict = Depends(get_current_principal),
                        db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(LoginSession).where(LoginSession.user_id == principal["user_id"],
                                   LoginSession.status == "active")
        .order_by(LoginSession.expires_at.desc())
    )).scalars().all()
    now = datetime.now(timezone.utc)
    return ok([{"session_id": s.id, "ip_address": s.ip_address, "device_info": s.device_info,
                "expires_at": s.expires_at,
                "expired": bool(s.expires_at and s.expires_at < now)}
               for s in rows])


@router.delete("/sessions/{session_id}")
async def revoke_session(session_id: str, principal: dict = Depends(get_current_principal),
                         db: AsyncSession = Depends(get_db)):
    await db.execute(
        update(LoginSession).where(LoginSession.id == session_id,
                                   LoginSession.user_id == principal["user_id"])
        .values(status="revoked")
    )
    await db.commit()
    return ok({"session_id": session_id, "status": "revoked"})
