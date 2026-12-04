"""认证与密码哈希：Argon2id + JWT。

密码哈希使用 argon2-cffi 的 Argon2id；JWT 由 PyJWT 签发/校验。
日志与响应中不得记录密码、Token 明文。
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
import jwt
from jwt.exceptions import PyJWTError as JWTError

from app.core.config import settings

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)


def hash_password(plain: str) -> str:
    return _ph.hash(plain)


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return _ph.verify(stored_hash, plain)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _encode_token(subject: str, role_claims: Dict[str, Any], expires_seconds: int, token_type: str) -> str:
    payload: Dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "iat": int(_now().timestamp()),
        "exp": int((_now() + timedelta(seconds=expires_seconds)).timestamp()),
        **role_claims,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(user_id: str, organization_id: str, roles: list[str], permissions: list[str]) -> str:
    return _encode_token(
        user_id,
        {"organization_id": organization_id, "roles": roles, "permissions": permissions},
        settings.access_token_expire_seconds,
        "access",
    )


def create_refresh_token(user_id: str, token_version: int) -> str:
    return _encode_token(user_id, {"token_version": token_version}, settings.refresh_token_expire_seconds, "refresh")


def decode_token(token: str) -> Dict[str, Any]:
    """解码并校验 JWT；失败抛 JWTError，由认证依赖统一转 401。"""
    return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])


def parse_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.split(" ")
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None
