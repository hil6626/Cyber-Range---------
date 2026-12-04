"""数据库引擎、会话与租户上下文。

生产：PostgreSQL 17 + 事务级 RLS 上下文；本地演示：SQLite（不启用 RLS）。
注意：设置租户上下文、业务读/写必须在同一事务内。
"""
from contextvars import ContextVar
from typing import Optional

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

_tenant_ctx: ContextVar[Optional[str]] = ContextVar("tenant_org_id", default=None)

engine = create_async_engine(
    settings.database_url,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    pool_timeout=settings.db_pool_timeout,
    pool_pre_ping=True,
    pool_recycle=settings.db_pool_recycle_seconds,
    echo=False,
)

AsyncSessionLocal = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

if settings.database_url.startswith("sqlite"):
    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover - 本机 SQLite
        cursor = dbapi_connection.cursor()
        # 多任务并发执行时允许读写并行；写锁等待避免立即 database is locked
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=15000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

if settings.database_url.startswith("postgresql"):
    @event.listens_for(engine.sync_engine, "begin")
    def _apply_tenant_on_begin(conn):  # pragma: no cover - 需 PostgreSQL 实例
        org_id = _tenant_ctx.get()
        if org_id:
            conn.execute(text("SELECT set_config('app.organization_id', :org_id, true)"),
                         {"org_id": org_id})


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
    """在当前请求上下文内设置组织 ID；PG 下每个新事务自动注入 RLS 变量。SQLite 空操作。"""
    if not _is_postgres():
        return
    if not organization_id:
        raise ValueError("事务内缺少 organization 上下文")
    _tenant_ctx.set(organization_id)
    await session.execute(
        text("SELECT set_config('app.organization_id', :org_id, true)"),
        {"org_id": organization_id},
    )
