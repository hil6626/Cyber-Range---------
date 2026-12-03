"""报告中心 API：真实生成、列表、状态与下载。"""
from typing import Optional

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found
from app.core.permissions import require_permission
from app.core.responses import ok
from app.models.red import ReportExport
from app.schemas.domain import ReportCreate
from app.services import report_service, storage_service

router = APIRouter(prefix="/reports", tags=["报告中心"])


@router.post("", status_code=201)
async def create_report(payload: ReportCreate,
                        principal: dict = Depends(require_permission("blue.reports.export")),
                        db: AsyncSession = Depends(get_db)):
    job = await report_service.create_job(db, principal, payload.model_dump())
    record = await report_service.generate(db, principal, job.id)
    return ok({"job_id": job.id, "report_id": record.id, "status": "completed",
               "format": record.format, "size": record.size_bytes, "sha256": record.sha256},
              code="CREATED", message="报告已生成")


@router.get("")
async def list_reports(principal: dict = Depends(require_permission("blue.reports.export")),
                       db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(ReportExport).where(ReportExport.organization_id == principal["organization_id"])
        .order_by(ReportExport.created_at.desc()).limit(200)
    )).scalars().all()
    return ok([{"report_id": r.id, "job_id": r.job_id, "report_type": r.report_type,
                "format": r.format, "status": r.status, "size_bytes": r.size_bytes,
                "sha256": r.sha256, "created_at": r.created_at} for r in rows])


@router.get("/{job_id}")
async def get_report(job_id: str, principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    job = await report_service.get_job(db, principal["organization_id"], job_id)
    return ok({"job_id": job.id, "job_type": job.job_type, "status": job.status,
               "progress": job.progress, "message": job.message, "result": job.result})


@router.get("/exports/{report_id}/download")
async def download_report(report_id: str,
                          principal: dict = Depends(require_permission("blue.reports.export")),
                          db: AsyncSession = Depends(get_db)):
    record = await report_service.get_export(db, principal["organization_id"], report_id)
    content = storage_service.get_bytes(record.storage_ref)
    filename = f"{record.report_type}_report_{record.id[:8]}.{record.format}"
    return Response(content=content, media_type={
        "html": "text/html", "md": "text/markdown", "csv": "text/csv",
        "json": "application/json", "pdf": "application/pdf",
    }.get(record.format, "application/octet-stream"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "X-Report-SHA256": record.sha256})
