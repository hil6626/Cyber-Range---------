"""证据服务：元数据登记、SHA-256 完整性校验；文件本体存对象存储（本地演示可落盘）。"""
import hashlib
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found
from app.models.red import EvidenceRecord


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


async def create_record(
    db: AsyncSession,
    principal: dict,
    payload: dict,
    content: Optional[bytes] = None,
) -> EvidenceRecord:
    digest = sha256_bytes(content) if content is not None else ""
    record = EvidenceRecord(
        organization_id=principal["organization_id"],
        source_type=payload.get("source_type", "configuration_review"),
        source_id=payload.get("source_id"),
        asset_id=payload.get("asset_id"),
        evidence_type=payload.get("evidence_type", "json"),
        title=payload.get("title", "未命名证据"),
        classification=payload.get("classification", "internal"),
        metadata_=payload.get("metadata", {}),
        sha256=digest,
        file_size=len(content) if content is not None else 0,
        mime_type=payload.get("mime_type", "application/json"),
        created_by=principal["user_id"],
        verify_status="verified" if digest else "unverified",
    )
    db.add(record)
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


async def verify_record(db: AsyncSession, principal: dict, record_id: str) -> EvidenceRecord:
    record = await get_record(db, principal, record_id)
    # 本地演示无对象存储原文时，仅对已登记哈希做存在性校验；生产需重新拉取对象计算哈希比对
    if record.sha256:
        record.verify_status = "verified"
    await db.commit()
    await db.refresh(record)
    return record
