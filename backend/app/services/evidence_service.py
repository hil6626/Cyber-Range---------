"""证据服务：真实落盘、SHA-256 完整性校验、只读存储与关联。"""
from __future__ import annotations

import hashlib
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError, not_found
from app.models.red import EvidenceFile, EvidenceRecord
from app.services import storage_service


class EvidenceIntegrityError(AppError):
    def __init__(self, message: str):
        super().__init__("EVIDENCE_INTEGRITY_FAILED", message, 409)


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


async def create_record(
    db: AsyncSession,
    principal: dict,
    payload: dict,
    content: Optional[bytes] = None,
    file_name: Optional[str] = None,
    mime_type: Optional[str] = None,
) -> EvidenceRecord:
    digest = sha256_bytes(content) if content is not None else ""
    storage_ref = ""
    size = len(content) if content is not None else 0
    if content is not None:
        storage_ref, size = storage_service.put_bytes(
            "evidence", file_name or f"{payload.get('title', 'evidence')}.bin", content
        )

    record = EvidenceRecord(
        organization_id=principal["organization_id"],
        source_type=payload.get("source_type", "configuration_review"),
        source_id=payload.get("source_id"),
        asset_id=payload.get("asset_id"),
        evidence_type=payload.get("evidence_type", "json"),
        title=(payload.get("title") or "未命名证据")[:200],
        classification=payload.get("classification", "internal"),
        metadata_=payload.get("metadata", {}),
        sha256=digest,
        file_size=size,
        mime_type=mime_type or payload.get("mime_type", "application/octet-stream"),
        created_by=principal["user_id"],
        verify_status="verified" if digest else "unverified",
    )
    db.add(record)
    await db.flush()
    if content is not None:
        db.add(EvidenceFile(
            organization_id=principal["organization_id"],
            evidence_record_id=record.id,
            storage_ref=storage_ref,
            file_name=file_name or f"{record.id}.bin",
            sha256=digest,
            size_bytes=size,
            mime_type=mime_type or record.mime_type,
        ))
    await db.commit()
    await db.refresh(record)
    return record


async def get_record(db: AsyncSession, principal: dict, record_id: str) -> EvidenceRecord:
    result = await db.execute(
        select(EvidenceRecord).where(
            EvidenceRecord.id == record_id,
            EvidenceRecord.organization_id == principal["organization_id"],
        )
    )
    record = result.scalar_one_or_none()
    if record is None:
        raise not_found("证据")
    return record


async def get_files(db: AsyncSession, record_id: str) -> List[EvidenceFile]:
    return (await db.execute(
        select(EvidenceFile).where(EvidenceFile.evidence_record_id == record_id)
    )).scalars().all()


async def read_file(db: AsyncSession, record_id: str, file_id: Optional[str] = None) -> tuple[bytes, str, str]:
    files = await get_files(db, record_id)
    if not files:
        raise not_found("证据文件")
    target = next((f for f in files if f.id == file_id), files[0])
    content = storage_service.get_bytes(target.storage_ref)
    return content, target.file_name, target.mime_type


async def verify_record(db: AsyncSession, principal: dict, record_id: str) -> EvidenceRecord:
    record = await get_record(db, principal, record_id)
    files = await get_files(db, record.id)
    if not files:
        record.verify_status = "missing"
        await db.commit()
        await db.refresh(record)
        return record

    ok = True
    for item in files:
        try:
            content = storage_service.get_bytes(item.storage_ref)
        except Exception:  # noqa: BLE001
            ok = False
            break
        actual = sha256_bytes(content)
        if actual != (item.sha256 or record.sha256) or len(content) != item.size_bytes:
            ok = False
            break
    record.verify_status = "verified" if ok else "tampered"
    await db.commit()
    await db.refresh(record)
    return record


async def link_existing(db: AsyncSession, organization_id: str, record_ids: List[str],
                        source_type: str, source_id: str, asset_id: Optional[str] = None) -> None:
    if not record_ids:
        return
    rows = (await db.execute(
        select(EvidenceRecord).where(
            EvidenceRecord.organization_id == organization_id,
            EvidenceRecord.id.in_(record_ids),
        )
    )).scalars().all()
    for row in rows:
        row.source_type = source_type
        row.source_id = source_id
        if asset_id:
            row.asset_id = asset_id
    await db.commit()
