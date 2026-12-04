"""凭据保险箱：Fernet 加密、按组织隔离、只回发掩码。

生产必须配置 CREDENTIAL_ENCRYPTION_KEY（KMS/密钥管理注入）。未配置时使用
开发回退派生密钥，并在健康检查中明确标记为 dev_fallback；生产启动应拒绝该状态。
"""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, validation_error
from app.models.system import EncryptedSecret


def _fernet() -> Fernet:
    source = settings.credential_encryption_key or ""
    if not source:
        if settings.is_production:
            raise AppError("SECRET_KEY_MISSING",
                           "生产环境未配置 CREDENTIAL_ENCRYPTION_KEY，凭据保险箱拒绝启用", 503)
        source = f"dev-only:{settings.jwt_secret_key}"
    digest = hashlib.sha256(source.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def vault_status() -> dict:
    return {
        "configured": bool(settings.credential_encryption_key),
        "mode": "kms_key" if settings.credential_encryption_key else
                ("dev_fallback" if not settings.is_production else "missing"),
    }


async def put_secret(db: AsyncSession, organization_id: str, ref: str, value: str,
                     name: str = "", actor_id: Optional[str] = None) -> EncryptedSecret:
    if not ref or not ref.strip():
        raise validation_error("凭据引用名不能为空")
    if not value:
        raise validation_error("凭据内容不能为空")
    if len(value) > 16_384:
        raise validation_error("凭据内容超过 16KB 上限")
    token = _fernet().encrypt(value.encode("utf-8")).decode("ascii")
    row = (await db.execute(
        select(EncryptedSecret).where(EncryptedSecret.organization_id == organization_id,
                                      EncryptedSecret.ref == ref.strip())
    )).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = EncryptedSecret(organization_id=organization_id, ref=ref.strip(),
                              name=name[:160], ciphertext=token, key_version=1,
                              created_by=actor_id, created_at=now, updated_at=now)
        db.add(row)
    else:
        row.ciphertext = token
        row.name = name[:160] if name else row.name
        row.key_version = (row.key_version or 1) + 1
        row.rotated_by = actor_id
        row.updated_at = now
    await db.flush()
    return row


async def get_secret(db: AsyncSession, organization_id: str, ref: str) -> Optional[str]:
    if not ref:
        return None
    row = (await db.execute(
        select(EncryptedSecret).where(EncryptedSecret.organization_id == organization_id,
                                      EncryptedSecret.ref == ref)
    )).scalar_one_or_none()
    if row is None:
        return None
    try:
        return _fernet().decrypt(row.ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise AppError("SECRET_DECRYPT_FAILED",
                       "凭据无法解密：密钥已轮换或密文损坏，请重新写入该引用", 500) from exc


async def require_secret(db: AsyncSession, organization_id: str, ref: str) -> str:
    value = await get_secret(db, organization_id, ref)
    if value is None:
        raise not_found(f"凭据引用 {ref}")
    return value


async def list_secrets(db: AsyncSession, organization_id: str) -> list[dict]:
    rows = (await db.execute(
        select(EncryptedSecret).where(EncryptedSecret.organization_id == organization_id)
        .order_by(EncryptedSecret.ref)
    )).scalars().all()
    return [{"ref": r.ref, "name": r.name, "key_version": r.key_version,
             "created_at": r.created_at, "updated_at": r.updated_at,
             "fingerprint": hashlib.sha256(r.ciphertext.encode("ascii")).hexdigest()[:12]}
            for r in rows]


async def delete_secret(db: AsyncSession, organization_id: str, ref: str) -> None:
    row = (await db.execute(
        select(EncryptedSecret).where(EncryptedSecret.organization_id == organization_id,
                                      EncryptedSecret.ref == ref)
    )).scalar_one_or_none()
    if row is None:
        raise not_found(f"凭据引用 {ref}")
    await db.delete(row)
    await db.flush()
