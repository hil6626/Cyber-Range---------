"""报告服务：异步 Job；PostgreSQL 为任务状态权威来源，WebSocket 仅做通知。

脚手架阶段报告生成 Worker 未接入；Job 记录状态如实保持 queued，不伪造生成结果。
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found
from app.models.system import AsyncJob


async def create_job(db: AsyncSession, principal: dict, payload: dict) -> AsyncJob:
    job = AsyncJob(
        organization_id=principal["organization_id"],
        job_type=payload.get("report_type", "report"),
        status="queued",
        progress=0,
        message="报告任务已登记，等待 Worker 处理",
        payload=payload,
        created_by=principal["user_id"],
        created_at=datetime.now(timezone.utc),
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return job


async def get_job(db: AsyncSession, organization_id: str, job_id: str) -> AsyncJob:
    result = await db.execute(
        select(AsyncJob).where(AsyncJob.id == job_id, AsyncJob.organization_id == organization_id)
    )
    job = result.scalar_one_or_none()
    if job is None:
        raise not_found("任务")
    return job
