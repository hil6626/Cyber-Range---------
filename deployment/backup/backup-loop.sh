#!/usr/bin/env bash
set -euo pipefail
INTERVAL="${BACKUP_INTERVAL_SECONDS:-86400}"
echo "backup loop interval=${INTERVAL}s"
while true; do
  if /usr/local/bin/backup.sh; then
    echo "backup cycle ok"
  else
    echo "backup cycle failed" >&2
  fi
  sleep "${INTERVAL}"
done
