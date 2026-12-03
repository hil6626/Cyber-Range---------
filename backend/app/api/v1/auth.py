"""身份认证 API：登录、刷新、登出、当前用户。"""
from fastapi import APIRouter, Depends, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.models.core import User
from app.schemas.auth import LoginRequest, RefreshRequest, TokenData, UserInfo
from app.services import auth_service, audit_service

router = APIRouter(prefix="/auth", tags=["身份认证"])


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
