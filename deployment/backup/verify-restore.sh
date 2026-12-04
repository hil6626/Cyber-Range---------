#!/usr/bin/env bash
# PostgreSQL 恢复演练：把 backup.sh 产出的 custom-format dump 恢复到独立空库，
# 校验表数量/alembic 版本；绝不覆盖生产应用库。
# 用法：APP_DATABASE_URL=... RESTORE_DATABASE_URL=... CONFIRM_RESTORE_DRILL=YES \
#       ./verify-restore.sh /backups/<STAMP>
set -euo pipefail

: "${BACKUP_DIR:?usage: BACKUP_DIR=/backups/<STAMP> verify-restore.sh}"
: "${RESTORE_DATABASE_URL:?RESTORE_DATABASE_URL required（独立空库）}"
: "${APP_DATABASE_URL:?APP_DATABASE_URL required（用于同名库保护）}"
: "${CONFIRM_RESTORE_DRILL:=NO}"

if [[ "${CONFIRM_RESTORE_DRILL}" != "YES" ]]; then
  echo "DRY_RUN: 设置 CONFIRM_RESTORE_DRILL=YES 才执行恢复演练" >&2
  exit 0
fi
if [[ ! -f "${BACKUP_DIR}/postgres.dump" ]]; then
  echo "missing ${BACKUP_DIR}/postgres.dump" >&2
  exit 2
fi
command -v pg_restore >/dev/null || { echo "pg_restore not found" >&2; exit 2; }
command -v psql >/dev/null || { echo "psql not found" >&2; exit 2; }

APP_URL="$(printf '%s' "${APP_DATABASE_URL}" | sed -E 's#postgresql[+][a-z0-9]+://#postgresql://#')"
DRILL_URL="$(printf '%s' "${RESTORE_DATABASE_URL}" | sed -E 's#postgresql[+][a-z0-9]+://#postgresql://#')"
APP_DB="$(psql "${APP_URL}" -Atc 'select current_database()')"
DRILL_DB="$(psql "${DRILL_URL}" -Atc 'select current_database()')"
if [[ "${APP_DB}" == "${DRILL_DB}" ]]; then
  echo "REFUSE: restore target equals application database (${APP_DB})" >&2
  exit 3
fi
if [[ "${DRILL_DB}" != *restore* ]]; then
  echo "REFUSE: target database name must contain 'restore' (got ${DRILL_DB})" >&2
  exit 3
fi

echo "[1/3] pg_restore -> ${DRILL_DB}"
pg_restore --clean --if-exists --no-owner --no-acl \
  --dbname="${DRILL_URL}" "${BACKUP_DIR}/postgres.dump"

echo "[2/3] table count / alembic version"
TABLES="$(psql "${DRILL_URL}" -Atc \
  "select count(*) from information_schema.tables where table_schema='public'")"
VERSION="$(psql "${DRILL_URL}" -Atc \
  "select version_num from alembic_version limit 1" 2>/dev/null || true)"
if [[ "${TABLES}" -lt 10 ]]; then
  echo "FAIL: restored tables=${TABLES}" >&2
  exit 4
fi
if [[ -z "${VERSION}" ]]; then
  echo "FAIL: alembic_version missing after restore" >&2
  exit 4
fi
echo "RESTORE_DRILL=PASS database=${DRILL_DB} tables=${TABLES} alembic=${VERSION}"

echo "[3/3] evidence"
printf 'database=%s\ntables=%s\nalembic=%s\nbackup=%s\n' \
  "${DRILL_DB}" "${TABLES}" "${VERSION}" "${BACKUP_DIR}" \
  | tee "${BACKUP_DIR}/restore-drill.txt"
