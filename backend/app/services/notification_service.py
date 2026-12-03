"""通知服务：数据库持久化 + WebSocket 实时推送（进程内总线）。"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import Notification
from app.services import event_bus


async def notify(db: AsyncSession, organization_id: str, type_: str, title: str,
                 body: str = "", user_id: Optional[str] = None, commit: bool = True) -> Notification:
    row = Notification(
        organization_id=organization_id, user_id=user_id, type=type_,
        title=title[:200], body=body, read=False,
        created_at=datetime.now(timezone.utc),
    )
    db.add(row)
    if commit:
        await db.commit()
        await db.refresh(row)
    else:
        await db.flush()
    event_bus.bus.publish("notification", {"id": row.id, "type": type_, "title": title, "body": body})
    return row


async def mark_read(db: AsyncSession, organization_id: str, notification_id: str, read: bool = True) -> bool:
    row = (await db.execute(
        select(Notification).where(Notification.id == notification_id,
                                   Notification.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        return False
    row.read = read
    await db.commit()
    return True
