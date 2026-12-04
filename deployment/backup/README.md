# 备份与恢复

目标不是“有备份脚本”，而是能在干净主机上按顺序恢复并留下记录。

## 建议 RPO / RTO

| 数据 | RPO | RTO |
|---|---|---|
| 用户、授权、审计 | 5 分钟 | 1 小时 |
| 任务与证据 | 5 分钟 | 1 小时 |
| 知识源与情报 | 24 小时 | 4 小时 |
| 向量索引 | 24 小时（可重建） | 4 小时 |
| 临时缓存 | 可重建 | 2 小时 |

## 执行

```bash
export DATABASE_ADMIN_URL='postgresql+psycopg://...'
export QDRANT_URL='http://127.0.0.1:6333'
export QDRANT_API_KEY='...'
export S3_ENDPOINT='http://127.0.0.1:9000'
export S3_ACCESS_KEY='...'
export S3_SECRET_KEY='...'
./backup.sh
```

`backup.sh` 生成 `postgres.dump`、Qdrant snapshot、MinIO 对象镜像、manifest 与 SHA256SUMS，并按 `RETENTION_DAYS` 清理旧目录。

恢复默认是 dry-run；只有显式 `CONFIRM_RESTORE=YES` 才覆盖目标：

```bash
CONFIRM_RESTORE=YES ./restore.sh /backups/20261204T120000Z
```

## 容器化定时备份

`docker-compose.yml` 提供 `backup` profile：

```bash
cd deployment
docker compose --profile backup up -d backup
docker compose logs -f backup
```

容器按 `BACKUP_INTERVAL_SECONDS` 循环执行；备份落在 `backup_data` 卷。恢复仍在隔离环境手工执行，默认 dry-run。

## 验收记录（必须由执行人填写，不能由平台代填）

- [ ] 在隔离环境完成 PostgreSQL 全量恢复
- [ ] 完成 Qdrant collection 快照恢复或索引重建
- [ ] 完成 MinIO 对象恢复并校验 SHA256SUMS
- [ ] 完成 Redis 故障后任务重新领取
- [ ] 完成 Agent/Worker 重启后的任务恢复
- [ ] 记录实际 RPO/RTO 与失败项
