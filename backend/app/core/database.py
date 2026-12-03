"""数据库引擎、会话与租户上下文。

生产：PostgreSQL 17 + 事务级 RLS 上下文；本地演示：SQLite（不启用 RLS）。
注意：设置租户上下文、业务读/写必须在同一事务内。
"""
from typing import Optional

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

engine = create_async_engine(
    settings.database_url,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
    pool_recycle=1800,
    echo=False,
)

AsyncSessionLocal = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)


async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def _is_postgres() -> bool:
    return settings.database_url.startswith("postgresql")


async def set_tenant_context(session: AsyncSession, organization_id: Optional[str]) -> None:
    """在当前事务内设置组织上下文（PG RLS 使用）。SQLite 下为空操作。"""
    if not _is_postgres():
        return
    if not organization_id:
        raise ValueError("事务内缺少 organization 上下文")
    await session.execute(
        text("SELECT set_config('app.organization_id', :org_id, true)"),
        {"org_id": organization_id},
    )
