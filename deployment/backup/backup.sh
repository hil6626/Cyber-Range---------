#!/usr/bin/env bash
# PostgreSQL + Qdrant + MinIO 备份。必须在目标生产主机执行并记录到审计日志。
# 依赖：pg_dump / curl / mc / tar / gzip；凭据只从环境变量读取，不写日志。
set -euo pipefail

: "${DATABASE_ADMIN_URL:?DATABASE_ADMIN_URL required}"
: "${QDRANT_URL:?QDRANT_URL required}"
: "${QDRANT_API_KEY:?QDRANT_API_KEY required}"
: "${S3_ENDPOINT:?S3_ENDPOINT required}"
: "${S3_ACCESS_KEY:?S3_ACCESS_KEY required}"
: "${S3_SECRET_KEY:?S3_SECRET_KEY required}"
: "${S3_BUCKET:=evidence}"
: "${QDRANT_COLLECTION:=knowledge_chunks}"
: "${BACKUP_DIR:=/backups}"
: "${RETENTION_DAYS:=14}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_DIR}/${STAMP}"
mkdir -p "${DEST}"
umask 077

# Compose 注入的是 SQLAlchemy URL（postgresql+psycopg://...）；pg_dump 只接受 postgresql://。
PG_URL="$(printf '%s' "${DATABASE_ADMIN_URL}" | sed -E 's#postgresql[+][a-z0-9]+://#postgresql://#')"

echo "[1/4] PostgreSQL custom-format dump"
pg_dump --dbname="${PG_URL}" --format=custom --no-owner --no-acl \
  --file="${DEST}/postgres.dump"

echo "[2/4] Qdrant collection snapshot"
SNAP_JSON="${DEST}/qdrant-snapshot.json"
QDRANT_API_KEY="${QDRANT_API_KEY}" curl -fsS -X POST \
  -H "api-key: ${QDRANT_API_KEY}" \
  "${QDRANT_URL%/}/collections/${QDRANT_COLLECTION}/snapshots" \
  -o "${SNAP_JSON}"
SNAP_NAME="$(sed -n 's/.*"name":"\([^"]*\)".*/\1/p' "${SNAP_JSON}")"
if [[ -z "${SNAP_NAME}" ]]; then
  echo "cannot parse Qdrant snapshot name from ${SNAP_JSON}" >&2
  exit 3
fi
QDRANT_API_KEY="${QDRANT_API_KEY}" curl -fsS \
  -H "api-key: ${QDRANT_API_KEY}" \
  "${QDRANT_URL%/}/collections/${QDRANT_COLLECTION}/snapshots/${SNAP_NAME}" \
  -o "${DEST}/qdrant.snapshot"

echo "[3/4] MinIO object mirror"
mc alias set backup "${S3_ENDPOINT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" >/dev/null
mc mirror --overwrite --preserve "backup/${S3_BUCKET}" "${DEST}/objects"

echo "[4/4] Manifest + checksum"
cat > "${DEST}/manifest.txt" <<EOF
timestamp=${STAMP}
database=postgresql
qdrant=${QDRANT_URL}
bucket=${S3_BUCKET}
retention_days=${RETENTION_DAYS}
EOF
( cd "${DEST}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )

find "${BACKUP_DIR}" -mindepth 1 -maxdepth 1 -type d -mtime "+${RETENTION_DAYS}" -print -exec rm -rf {} \;
echo "BACKUP_OK ${DEST}"
