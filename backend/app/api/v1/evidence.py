"""证据中心 API。"""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.models.red import EvidenceRecord
from app.schemas.domain import EvidenceCreate
from app.services import evidence_service

router = APIRouter(prefix="/evidence", tags=["证据中心"])


@router.get("")
async def list_evidence(principal: dict = Depends(get_current_principal), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(EvidenceRecord).where(EvidenceRecord.organization_id == principal["organization_id"])
        .order_by(EvidenceRecord.created_at.desc())
    )
    return ok([{
        "id": e.id, "title": e.title, "source_type": e.source_type, "asset_id": e.asset_id,
        "evidence_type": e.evidence_type, "classification": e.classification,
        "sha256": e.sha256, "file_size": e.file_size, "verify_status": e.verify_status,
        "archived": e.archived,
    } for e in result.scalars().all()])


@router.post("", status_code=201)
async def create_evidence(payload: EvidenceCreate, principal: dict = Depends(get_current_principal),
                         db: AsyncSession = Depends(get_db)):
    e = await evidence_service.create_record(db, principal, payload.model_dump())
    return ok({"id": e.id, "sha256": e.sha256, "verify_status": e.verify_status},
              code="CREATED", message="证据元数据已登记")


@router.get("/{evidence_id}")
async def get_evidence(evidence_id: str, principal: dict = Depends(get_current_principal),
                       db: AsyncSession = Depends(get_db)):
    e = await evidence_service.get_record(db, principal, evidence_id)
    return ok({
        "id": e.id, "title": e.title, "source_type": e.source_type, "source_id": e.source_id,
        "asset_id": e.asset_id, "evidence_type": e.evidence_type, "metadata": e.metadata_,
        "sha256": e.sha256, "file_size": e.file_size, "verify_status": e.verify_status,
    })


@router.post("/{evidence_id}/verify")
async def verify_evidence(evidence_id: str, principal: dict = Depends(get_current_principal),
                          db: AsyncSession = Depends(get_db)):
    e = await evidence_service.verify_record(db, principal, evidence_id)
    return ok({"id": e.id, "verify_status": e.verify_status})
