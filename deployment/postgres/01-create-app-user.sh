#!/bin/sh
# 首次初始化创建非超级应用角色；表结构与 RLS 由 backend-migrate 在迁移后处理。
set -eu
APP_USER="${APP_DB_USER:-app_user}"
APP_PASSWORD="${APP_DB_PASSWORD:?APP_DB_PASSWORD 必须由密钥管理注入}"

case "$APP_USER" in
  *[!a-z0-9_]*|"") echo "APP_DB_USER 必须为小写 PostgreSQL 标识符" >&2; exit 1 ;;
esac

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_user="$APP_USER" -v app_password="$APP_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD %L',
              :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec
SELECT format('ALTER ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %L',
              :'app_user', :'app_password') \gexec
SQL
