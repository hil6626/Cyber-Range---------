#!/usr/bin/env bash
# 恢复演练/灾难恢复入口。默认只打印计划；必须显式 CONFIRM_RESTORE=YES 才执行。
# 恢复会覆盖目标数据库与对象存储，禁止在未隔离的生产主库上直接执行。
set -euo pipefail

: "${DATABASE_ADMIN_URL:?DATABASE_ADMIN_URL required}"
: "${QDRANT_URL:?QDRANT_URL required}"
: "${QDRANT_API_KEY:?QDRANT_API_KEY required}"
: "${QDRANT_COLLECTION:=knowledge_chunks}"
: "${S3_ENDPOINT:?S3_ENDPOINT required}"
: "${S3_ACCESS_KEY:?S3_ACCESS_KEY required}"
: "${S3_SECRET_KEY:?S3_SECRET_KEY required}"
: "${S3_BUCKET:=evidence}"
: "${1:?usage: restore.sh <backup-dir>}"
BACKUP_DIR="$1"
: "${CONFIRM_RESTORE:=NO}"

if [[ ! -f "${BACKUP_DIR}/postgres.dump" ]]; then
  echo "missing ${BACKUP_DIR}/postgres.dump" >&2
  exit 2
fi

echo "PLAN:"
echo "  pg_restore --clean --if-exists --no-owner --no-acl -d <admin> ${BACKUP_DIR}/postgres.dump"
echo "  curl -F snapshot=@... ${QDRANT_URL}/collections/${QDRANT_COLLECTION}/snapshots/upload"
echo "  mc mirror ${BACKUP_DIR}/objects ${S3_ENDPOINT}/${S3_BUCKET}"

if [[ "${CONFIRM_RESTORE}" != "YES" ]]; then
  echo "DRY_RUN: 设置 CONFIRM_RESTORE=YES 才会执行恢复" >&2
  exit 0
fi

PG_URL="$(printf '%s' "${DATABASE_ADMIN_URL}" | sed -E 's#postgresql[+][a-z0-9]+://#postgresql://#')"

echo "[1/3] PostgreSQL restore"
pg_restore --clean --if-exists --no-owner --no-acl \
  --dbname="${PG_URL}" "${BACKUP_DIR}/postgres.dump"

echo "[2/3] Qdrant snapshot upload"
if [[ -f "${BACKUP_DIR}/qdrant.snapshot" ]]; then
  curl -fsS -X POST \
    -H "api-key: ${QDRANT_API_KEY}" \
    -F "snapshot=@${BACKUP_DIR}/qdrant.snapshot" \
    "${QDRANT_URL%/}/collections/${QDRANT_COLLECTION}/snapshots/upload?priority=snapshot"
else
  echo "WARN: qdrant.snapshot 不存在，跳过；需要按索引重建流程处理" >&2
fi

echo "[3/3] MinIO restore"
mc alias set restore "${S3_ENDPOINT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" >/dev/null
mc mirror --overwrite --preserve "${BACKUP_DIR}/objects" "restore/${S3_BUCKET}"

echo "RESTORE_DONE ${BACKUP_DIR}"
