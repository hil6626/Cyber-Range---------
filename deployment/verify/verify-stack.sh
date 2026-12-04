#!/usr/bin/env bash
# Compose 冷启动/健康验收（在 deployment 目录执行）。
# 不读取/打印 .env 中的密钥；只检查容器状态与只读健康端点。
set -euo pipefail

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${COMPOSE_DIR}"
: "${ENV_FILE:=.env}"
: "${FRONTEND_URL:=http://127.0.0.1}"
COMPOSE=(docker compose --env-file "${ENV_FILE}" -f docker-compose.yml)

echo "[1/5] compose config"
"${COMPOSE[@]}" config -q

echo "[2/5] required services running"
for svc in postgres redis qdrant minio backend frontend; do
  cid="$("${COMPOSE[@]}" ps -q "${svc}")"
  if [[ -z "${cid}" ]]; then
    echo "FAIL: ${svc} has no container" >&2
    exit 2
  fi
  state="$(docker inspect -f '{{.State.Status}}' "${cid}")"
  health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${cid}")"
  echo "  ${svc}: state=${state} health=${health}"
  if [[ "${state}" != "running" ]]; then
    echo "FAIL: ${svc} state=${state}" >&2
    exit 3
  fi
  if [[ "${health}" == "unhealthy" ]]; then
    echo "FAIL: ${svc} unhealthy" >&2
    exit 4
  fi
done

echo "[3/5] backend readiness"
"${COMPOSE[@]}" exec -T backend sh -lc 'curl -fsS http://127.0.0.1:8000/health/ready'

echo "[4/5] dependency probes from backend network"
"${COMPOSE[@]}" exec -T backend sh -lc \
  'curl -fsS -H "api-key: ${QDRANT_API_KEY}" http://qdrant:6333/collections >/dev/null && echo QDRANT_OK'
"${COMPOSE[@]}" exec -T backend sh -lc \
  'curl -fsS http://minio:9000/minio/health/live >/dev/null && echo MINIO_OK'
"${COMPOSE[@]}" exec -T redis sh -lc \
  'redis-cli -a "$REDIS_PASSWORD" ping | grep -q PONG && echo REDIS_OK'

echo "[5/5] frontend and public API"
curl -fsS "${FRONTEND_URL}/" >/dev/null && echo FRONTEND_OK
curl -fsS "${FRONTEND_URL}/api/v1/system/version" && echo
echo "COMPOSE_VERIFY=PASS"
