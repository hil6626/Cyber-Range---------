#!/bin/sh
set -eu
# 生产启动顺序：
# 1) backend-migrate 单次容器以表 owner 执行 Alembic + RLS + 最小权限授予；
# 2) 应用容器以非超级 app_user 启动，不再重复执行 DDL 迁移。
if [ "${MIGRATE_ONLY:-0}" = "1" ]; then
  echo "[entrypoint] migrate-only: alembic upgrade head"
  alembic upgrade head
  echo "[entrypoint] migrate-only: apply RLS and grants"
  python scripts/apply_rls.py
  exit 0
fi

if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
  echo "[entrypoint] running alembic upgrade head"
  alembic upgrade head
fi

exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers "${UVICORN_WORKERS:-2}"
