"""报告中心 API（异步 Job 脚手架）。"""
from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_principal
from app.core.responses import ok
from app.schemas.domain import ReportCreate
from app.services import report_service
from app.core.database import get_db
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/reports", tags=["报告中心"])


@router.post("", status_code=202)
async def create_report(payload: ReportCreate, principal: dict = Depends(get_current_principal),
                       db: AsyncSession = Depends(get_db)):
    job = await report_service.create_job(db, principal, payload.model_dump())
    return ok({"job_id": job.id, "status": job.status}, code="ACCEPTED", message="报告任务已排队")


@router.get("/{job_id}")
async def get_report(job_id: str, principal: dict = Depends(get_current_principal),
                     db: AsyncSession = Depends(get_db)):
    job = await report_service.get_job(db, principal["organization_id"], job_id)
    return ok({"job_id": job.id, "job_type": job.job_type, "status": job.status,
               "progress": job.progress, "message": job.message, "result": job.result})
