"""生产 RLS 启用：迁移完成后以表 owner 执行，随后把 DML 权限授予非超级应用角色。

必须由 `backend-migrate` 初始化容器执行，不能让应用启动流程以 app_user 执行 DDL。
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from sqlalchemy import create_engine, text

ADMIN_URL = os.getenv("DATABASE_ADMIN_URL") or os.getenv("DATABASE_URL", "")
APP_USER = os.getenv("APP_DB_USER", "")
APP_PASSWORD = os.getenv("APP_DB_PASSWORD", "")
RLS_SQL_PATH = Path(os.getenv("RLS_SQL_PATH", "/db/enable_rls.sql"))


def _sync_url(url: str) -> str:
    return url.replace("postgresql+asyncpg://", "postgresql+psycopg://")


def main() -> None:
    if not ADMIN_URL:
        raise SystemExit("DATABASE_ADMIN_URL/DATABASE_URL 未配置")
    if not APP_USER:
        raise SystemExit("APP_DB_USER 未配置；拒绝在无法授予最小权限时启用 RLS")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_USER):
        raise SystemExit("APP_DB_USER 必须为小写 PostgreSQL 标识符")
    if not RLS_SQL_PATH.exists():
        raise SystemExit(f"RLS SQL 不存在: {RLS_SQL_PATH}")
    engine = create_engine(_sync_url(ADMIN_URL), future=True)
    with engine.begin() as conn:
        conn.execute(text("SELECT 1"))
        # 1. 应用角色必须是非超级用户、无 BYPASSRLS；已有卷也确保密码与属性正确
        conn.execute(text(f"""
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_USER}') THEN
                CREATE ROLE {APP_USER} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
              END IF;
              ALTER ROLE {APP_USER} NOSUPERUSER NOBYPASSRLS;
            END $$;
        """))
        if APP_PASSWORD:
            conn.exec_driver_sql(f"ALTER ROLE {APP_USER} PASSWORD %s", (APP_PASSWORD,))
        # 2. 表/序列最小 DML 权限；不授予 DDL
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {APP_USER}"))
        conn.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {APP_USER}"))
        conn.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {APP_USER}"))
        conn.execute(text(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_USER}"))
        conn.execute(text(
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            f"GRANT USAGE, SELECT ON SEQUENCES TO {APP_USER}"))
        # 3. 启用 RLS（FORCE 对表 owner 也生效；应用角色本来就不是 owner）
        # Escape PostgreSQL format() placeholders for psycopg's pyformat parser.
        sql = RLS_SQL_PATH.read_text(encoding="utf-8").replace("%", "%%")
        conn.exec_driver_sql(sql)
    print(f"RLS_APPLIED app_user={APP_USER} sql={RLS_SQL_PATH}")


if __name__ == "__main__":
    main()
