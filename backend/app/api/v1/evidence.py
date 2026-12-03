"""证据中心 API：上传、元数据登记、完整性校验、下载与归档。"""
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.red import EvidenceFile, EvidenceRecord
from app.schemas.domain import EvidenceCreate
from app.services import evidence_service

router = APIRouter(prefix="/evidence", tags=["证据中心"])


def _dict(e: EvidenceRecord) -> dict:
    return {"id": e.id, "title": e.title, "source_type": e.source_type, "asset_id": e.asset_id,
            "source_id": e.source_id, "evidence_type": e.evidence_type,
            "classification": e.classification, "sha256": e.sha256,
            "file_size": e.file_size, "mime_type": e.mime_type,
            "verify_status": e.verify_status, "archived": e.archived,
            "created_at": e.created_at}


@router.get("")
async def list_evidence(principal: dict = Depends(require_permission("red.evidence.read")),
                        db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(EvidenceRecord).where(EvidenceRecord.organization_id == principal["organization_id"])
        .order_by(EvidenceRecord.created_at.desc()).limit(500)
    )
    return ok([_dict(e) for e in result.scalars().all()])


@router.post("", status_code=201)
async def create_evidence(payload: EvidenceCreate,
                          principal: dict = Depends(require_permission("red.evidence.read")),
                          db: AsyncSession = Depends(get_db)):
    e = await evidence_service.create_record(db, principal, payload.model_dump())
    return ok(_dict(e), code="CREATED", message="证据元数据已登记（未附文件）")


@router.post("/upload", status_code=201)
async def upload_evidence(
    file: UploadFile = File(...),
    title: str = Form(...),
    evidence_type: str = Form("artifact"),
    asset_id: Optional[str] = Form(None),
    classification: str = Form("internal"),
    principal: dict = Depends(require_permission("red.evidence.read")),
    db: AsyncSession = Depends(get_db),
):
    content = await file.read()
    if len(content) == 0:
        raise validation_error("上传文件为空")
    if len(content) > settings.max_upload_bytes:
        raise validation_error(f"文件超过上限 {settings.max_upload_bytes} 字节")
    record = await evidence_service.create_record(
        db, principal,
        {"source_type": "manual_upload", "asset_id": asset_id, "evidence_type": evidence_type,
         "title": title, "classification": classification,
         "metadata": {"original_name": file.filename}},
        content=content, file_name=file.filename or "evidence.bin",
        mime_type=file.content_type or "application/octet-stream",
    )
    return ok(_dict(record), code="CREATED", message="证据已落盘并计算 SHA-256")


@router.get("/{evidence_id}")
async def get_evidence(evidence_id: str,
                       principal: dict = Depends(require_permission("red.evidence.read")),
                       db: AsyncSession = Depends(get_db)):
    e = await evidence_service.get_record(db, principal, evidence_id)
    files = await evidence_service.get_files(db, e.id)
    return ok({**_dict(e), "metadata": e.metadata_,
               "files": [{"file_id": f.id, "file_name": f.file_name, "sha256": f.sha256,
                          "size_bytes": f.size_bytes, "mime_type": f.mime_type} for f in files]})


@router.post("/{evidence_id}/verify")
async def verify_evidence(evidence_id: str,
                          principal: dict = Depends(require_permission("red.evidence.read")),
                          db: AsyncSession = Depends(get_db)):
    e = await evidence_service.verify_record(db, principal, evidence_id)
    message = "完整性校验通过" if e.verify_status == "verified" else f"校验异常：{e.verify_status}"
    return ok({"id": e.id, "verify_status": e.verify_status}, message=message)


@router.get("/{evidence_id}/download")
async def download_evidence(evidence_id: str, file_id: Optional[str] = None,
                            principal: dict = Depends(require_permission("red.evidence.read")),
                            db: AsyncSession = Depends(get_db)):
    e = await evidence_service.get_record(db, principal, evidence_id)
    content, filename, mime = await evidence_service.read_file(db, e.id, file_id)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"',
               "X-Evidence-SHA256": e.sha256,
               "Cache-Control": "no-store"}
    return Response(content=content, media_type=mime or "application/octet-stream", headers=headers)


@router.post("/{evidence_id}/archive")
async def archive_evidence(evidence_id: str,
                           principal: dict = Depends(require_permission("red.evidence.read")),
                           db: AsyncSession = Depends(get_db)):
    e = await evidence_service.get_record(db, principal, evidence_id)
    e.archived = True
    await db.commit()
    return ok({"id": e.id, "archived": True}, message="证据已归档锁定")
