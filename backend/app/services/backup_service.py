"""备份与恢复：SQLite 在线备份（真实 sqlite3 backup API）/ PostgreSQL pg_dump。

恢复必须二次确认，并在恢复前自动生成安全备份；PG 在线恢复不在应用内执行，
返回明确指引，避免半途破坏生产库。
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import engine
from app.core.exceptions import AppError, not_found, validation_error
from app.models.audit import BackupRecord
from app.services import storage_service


class BackupError(AppError):
    def __init__(self, message: str, status_code: int = 500):
        super().__init__("BACKUP_FAILED", message, status_code)


def _sqlite_path() -> Path:
    url = settings.database_url
    if not url.startswith("sqlite"):
        raise BackupError("当前数据库不是 SQLite")
    raw = url.split("///", 1)[-1]
    return Path(raw).resolve()


async def create_backup(db: AsyncSession, principal: dict, backup_type: str = "full") -> BackupRecord:
    record = BackupRecord(
        organization_id=principal["organization_id"], backup_type=backup_type,
        status="running", requested_by=principal["user_id"],
        created_at=datetime.now(timezone.utc),
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)

    try:
        if settings.database_url.startswith("sqlite"):
            source = _sqlite_path()
            if not source.exists():
                raise BackupError("数据库文件不存在")
            with tempfile.TemporaryDirectory(prefix="backup_") as tmp:
                dest = Path(tmp) / "backup.db"
                src = sqlite3.connect(str(source))
                dst = sqlite3.connect(str(dest))
                try:
                    src.backup(dst)
                finally:
                    src.close()
                    dst.close()
                content = dest.read_bytes()
        else:
            pg_dump = shutil.which("pg_dump")
            if not pg_dump:
                raise BackupError("未找到 pg_dump，无法执行 PostgreSQL 备份")
            with tempfile.TemporaryDirectory(prefix="backup_") as tmp:
                dest = Path(tmp) / "backup.sql"
                with dest.open("wb") as handle:
                    proc = subprocess.run([pg_dump, "--no-owner", "--format=plain",
                                           settings.database_url.replace("postgresql+psycopg", "postgresql")],
                                          stdout=handle, stderr=subprocess.PIPE, timeout=600)
                if proc.returncode != 0:
                    raise BackupError(f"pg_dump 失败: {proc.stderr.decode('utf-8', 'ignore')[:300]}")
                content = dest.read_bytes()

        name = f"backup_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.db" if settings.database_url.startswith("sqlite") \
            else f"backup_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.sql"
        ref, size = storage_service.put_bytes("backups", name, content)
        record.status = "completed"
        record.storage_ref = ref
        record.size_bytes = size
        record.checksum = hashlib.sha256(content).hexdigest()
        record.completed_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(record)
        return record
    except Exception as exc:  # noqa: BLE001
        record.status = "failed"
        record.completed_at = datetime.now(timezone.utc)
        await db.commit()
        if isinstance(exc, AppError):
            raise
        raise BackupError(f"备份失败: {exc}") from exc


async def list_backups(db: AsyncSession, organization_id: str):
    return (await db.execute(
        select(BackupRecord).where(BackupRecord.organization_id == organization_id)
        .order_by(BackupRecord.created_at.desc())
    )).scalars().all()


async def verify_backup(db: AsyncSession, organization_id: str, backup_id: str) -> dict:
    record = await _get(db, organization_id, backup_id)
    if not record.storage_ref:
        raise BackupError("备份文件引用为空")
    content = storage_service.get_bytes(record.storage_ref)
    actual = hashlib.sha256(content).hexdigest()
    return {"backup_id": record.id, "checksum_match": actual == record.checksum,
            "size_match": len(content) == record.size_bytes, "size": len(content)}


async def restore_backup(db: AsyncSession, principal: dict, backup_id: str, confirm: str) -> dict:
    if confirm != "RESTORE":
        raise validation_error("恢复操作必须显式传入 confirm=RESTORE")
    record = await _get(db, principal["organization_id"], backup_id)
    if record.status != "completed":
        raise BackupError("备份未完成，不能恢复")
    content = storage_service.get_bytes(record.storage_ref)
    if hashlib.sha256(content).hexdigest() != record.checksum:
        raise BackupError("备份校验失败，拒绝恢复")

    if not settings.database_url.startswith("sqlite"):
        raise BackupError("PostgreSQL 在线恢复请由 DBA 按 runbook 执行（应用内不执行破坏性恢复）", 501)

    # 恢复前自动备份当前库
    safety = await create_backup(db, principal, "pre_restore")
    await engine.dispose()
    target = _sqlite_path()
    tmp = target.with_suffix(".restore.tmp")
    tmp.write_bytes(content)
    os.replace(tmp, target)
    await engine.dispose()
    return {"restored_from": record.id, "safety_backup_id": safety.id,
            "note": "恢复完成；服务已重新建立数据库连接，请刷新页面并复核数据"}


async def _get(db: AsyncSession, organization_id: str, backup_id: str) -> BackupRecord:
    record = (await db.execute(
        select(BackupRecord).where(BackupRecord.id == backup_id,
                                   BackupRecord.organization_id == organization_id)
    )).scalar_one_or_none()
    if record is None:
        raise not_found("备份")
    return record
