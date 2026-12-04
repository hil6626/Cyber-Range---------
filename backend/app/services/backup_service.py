"""备份与恢复：SQLite 在线备份（真实 sqlite3 backup API）/ PostgreSQL pg_dump。

SQLite 可在应用内恢复到原库；PostgreSQL 只允许恢复到独立的恢复演练库
（`BACKUP_RESTORE_DATABASE_URL`），不覆盖生产主库。生产主库切换仍由 DBA runbook 执行。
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
from sqlalchemy.engine import make_url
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
        return await _restore_pg_drill(record, content)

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


async def _restore_pg_drill(record: BackupRecord, content: bytes) -> dict:
    """把 PostgreSQL 备份恢复到独立演练库，绝不覆盖生产主库。

    这是可验证的恢复演练，不等于生产主库在线切换；生产切换仍由 DBA 执行。
    """
    target_url = (settings.backup_restore_database_url or "").strip()
    if not target_url:
        raise BackupError(
            "未配置 BACKUP_RESTORE_DATABASE_URL，PostgreSQL 恢复演练不可用；"
            "生产主库恢复必须由 DBA 按 runbook 执行",
            501,
        )
    if not target_url.startswith("postgresql"):
        raise BackupError("BACKUP_RESTORE_DATABASE_URL 必须是 PostgreSQL 连接串")
    live = make_url(settings.database_url)
    drill = make_url(target_url)
    if (drill.database or "") == (live.database or ""):
        raise BackupError("恢复演练库不能与生产应用库同名，拒绝执行")
    if "restore" not in (drill.database or "").lower():
        raise BackupError("恢复演练库名必须包含 restore，避免误连生产库")

    psql = shutil.which("psql")
    if not psql:
        raise BackupError("未找到 psql，无法执行 PostgreSQL 恢复演练", 501)
    args, env = _psql_invocation(psql, target_url)
    # 先确认目标库可连接，并记录库名；不输出连接串或口令。
    probe = subprocess.run(
        args + ["-Atc", "select current_database()"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, env=env,
    )
    if probe.returncode != 0:
        raise BackupError(f"恢复演练库连接失败: {probe.stderr.decode('utf-8', 'ignore')[:200]}")
    database_name = probe.stdout.decode("utf-8", "ignore").strip()
    if database_name == (live.database or ""):
        raise BackupError("恢复演练库解析后仍与生产应用库同名，拒绝执行")

    with tempfile.TemporaryDirectory(prefix="restore_drill_") as tmp:
        dump = Path(tmp) / "backup.sql"
        dump.write_bytes(content)
        proc = subprocess.run(
            args + ["--set", "ON_ERROR_STOP=1", "--quiet", "-f", str(dump)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900, env=env,
        )
    if proc.returncode != 0:
        raise BackupError(f"pg_restore/psql 恢复演练失败: {proc.stderr.decode('utf-8', 'ignore')[:300]}")

    verify = subprocess.run(
        args + ["-Atc",
                "select count(*) from information_schema.tables where table_schema='public'"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env=env,
    )
    if verify.returncode != 0:
        raise BackupError(f"恢复后校验失败: {verify.stderr.decode('utf-8', 'ignore')[:200]}")
    table_count = int(verify.stdout.decode("utf-8", "ignore").strip() or "0")
    if table_count < 10:
        raise BackupError(f"恢复后表数量异常: {table_count}")
    version_probe = subprocess.run(
        args + ["-Atc", "select version_num from alembic_version limit 1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env=env,
    )
    alembic_version = version_probe.stdout.decode("utf-8", "ignore").strip() if version_probe.returncode == 0 else ""
    return {
        "restored_from": record.id,
        "mode": "restore_drill",
        "target_database": database_name,
        "table_count": table_count,
        "alembic_version": alembic_version,
        "checksum": record.checksum,
        "note": "仅恢复到独立演练库并完成表数量/迁移版本校验；生产主库未被修改",
    }


def _psql_invocation(psql: str, url: str) -> tuple[list[str], dict]:
    parsed = make_url(url)
    env = os.environ.copy()
    if parsed.password:
        env["PGPASSWORD"] = parsed.password
    for key in ("sslmode", "sslrootcert", "sslcert", "sslkey"):
        value = parsed.query.get(key)
        if isinstance(value, str) and value:
            env[f"PG{key.upper()}"] = value
    args = [psql, "-h", parsed.host or "localhost", "-p", str(parsed.port or 5432),
            "-U", parsed.username or "postgres", "-d", parsed.database or "postgres"]
    return args, env


async def _get(db: AsyncSession, organization_id: str, backup_id: str) -> BackupRecord:
    record = (await db.execute(
        select(BackupRecord).where(BackupRecord.id == backup_id,
                                   BackupRecord.organization_id == organization_id)
    )).scalar_one_or_none()
    if record is None:
        raise not_found("备份")
    return record
