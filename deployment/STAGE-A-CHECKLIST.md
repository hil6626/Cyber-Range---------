# 阶段 A：生产底座验收 — 目标环境执行清单

> 适用对象：在目标海外 VPC / 有 Docker Engine 的 Linux 主机上执行。
> 状态口径：PASS = 目标环境真实执行成功；FAIL = 执行后不满足标准；BLOCKED = 缺少依赖/配置/网络无法执行。
> 本机（Windows + VirtualBox 客户机）因 Docker daemon 不可用、无 PostgreSQL 客户端工具，**无法执行本清单的核心步骤**，必须在目标环境执行。

## 前置条件

| 检查项 | 标准 | 本机状态 |
|---|---|---|
| Docker Engine 24+ | `docker --version` 可输出版本 | 已安装但 daemon 不可用 |
| Docker Compose v2 | `docker compose version` 可输出版本 | 已安装 |
| PostgreSQL 客户端 | `psql`、`pg_dump`、`pg_restore` 可用 | ❌ 缺失 |
| 目标主机内存 | ≥ 8 GB / 建议 32 GB | N/A |
| 目标主机磁盘 | ≥ 200 GB SSD | N/A |

## 第 0 步：准备 .env

```bash
cd deployment
cp .env.stageA.template .env
# 编辑 .env，将所有 <...> 替换为真实值
# 确保无 CHANGE_ME / 请替换 / your-domain 等占位值
```

## 第 1 步：Compose 语法校验

```bash
cd deployment
docker compose --env-file .env -f docker-compose.yml config -q
```
**通过标准**：无报错，退出码 0。

## 第 2 步：构建镜像

```bash
docker compose --env-file .env -f docker-compose.yml --profile backup build --pull
```
**通过标准**：`backend`、`frontend`、`backup` 镜像均构建成功；后端镜像内 `psql --version` 为 PostgreSQL 17.x；`nuclei -version`、`ffuf -V` 可执行；前端构建无 TypeScript 错误。

## 第 3 步：启动数据服务

```bash
docker compose --env-file .env -f docker-compose.yml up -d postgres redis qdrant minio minio-init
docker compose --env-file .env -f docker-compose.yml ps
```
**通过标准**：postgres/redis/qdrant 为 healthy；minio 容器 running；minio-init 退出码 0。

## 第 4 步：迁移、RLS、app 角色

```bash
docker compose --env-file .env -f docker-compose.yml run --rm backend-migrate
```
**通过标准**：退出码 0；日志出现 `alembic upgrade head` 完成和 `RLS_APPLIED`；`app_user` 不是超级用户、无 `BYPASSRLS`。

## 第 5 步：启动应用

```bash
docker compose --env-file .env -f docker-compose.yml up -d backend frontend
docker compose --env-file .env -f docker-compose.yml ps
```
**通过标准**：backend healthy；frontend running；容器内 `curl http://127.0.0.1:8000/health/ready` 返回 `{"status":"ready","database":"ok"}`。

## 第 6 步：Compose 健康验收

```bash
cd deployment
FRONTEND_URL=http://127.0.0.1 bash ./verify/verify-stack.sh
```
**通过标准**：输出 `COMPOSE_VERIFY=PASS`。

## 第 7 步：生产接口探针

```bash
docker compose --env-file .env -f docker-compose.yml exec -T backend \
  env BASE_URL=http://127.0.0.1:8000 \
      ADMIN_USERNAME="$BOOTSTRAP_ADMIN_USERNAME" \
      ADMIN_PASSWORD="$BOOTSTRAP_ADMIN_PASSWORD" \
      python scripts/verify_production.py \
      --check-connectors \
      --output /tmp/verification-report.json

docker compose --env-file .env -f docker-compose.yml cp \
  backend:/tmp/verification-report.json ./verification-report.json
```
**通过标准**：`VERIFY_PRODUCTION=PASS`。`BLOCKED` 项必须逐项落到缺口表，不能把 `PARTIAL` 报成通过。

## 第 8 步：RLS 跨租户验收

```bash
docker compose --env-file .env -f docker-compose.yml exec -T \
  -e DATABASE_ADMIN_URL="$DATABASE_ADMIN_URL" \
  backend sh -lc \
  'python scripts/verify_rls.py --admin-url "$DATABASE_ADMIN_URL" --app-url "$DATABASE_URL" --json'
```
**通过标准**：`RLS_CHECK=PASS`，且以下全部 PASS：
- `app_role`：`current_user` 非 `pg_admin`，`rolsuper=false`
- `app_bypass_rls`：`rolbypassrls=false`
- `rls_policies`：所有含 `organization_id` 的非豁免表都有策略且 `FORCE RLS`
- 跨组织：B 看不到 A、A 看不到 B、A 对 B 的更新/删除影响行数为 0

## 第 9 步：备份与恢复演练

```bash
# 9.1 执行备份
docker compose --env-file .env -f docker-compose.yml \
  --profile backup run --rm --entrypoint /usr/local/bin/backup.sh backup

# 9.2 查找最近备份
docker compose --env-file .env -f docker-compose.yml \
  --profile backup run --rm --entrypoint /bin/sh backup -lc \
  'ls -1dt /backups/* | head -1'

# 9.3 恢复演练（独立空库）
docker compose --env-file .env -f docker-compose.yml \
  --profile backup run --rm \
  -e BACKUP_DIR=/backups/<STAMP> \
  -e RESTORE_DATABASE_URL="$BACKUP_RESTORE_DATABASE_URL" \
  -e APP_DATABASE_URL="$APP_DATABASE_URL" \
  -e CONFIRM_RESTORE_DRILL=YES \
  --entrypoint /usr/local/bin/verify-restore.sh backup
```
**通过标准**：`RESTORE_DRILL=PASS database=... tables>=10 alembic=...`；`backup/<STAMP>/restore-drill.txt` 存在。记录 RTO/RPO。

## 阶段 A 完成判定

以下全部满足，才可标注“阶段 A 通过 / 预生产可部署”：

- [ ] 第 1 步：`docker compose config -q` 退出码 0
- [ ] 第 2 步：镜像构建全绿
- [ ] 第 3 步：数据服务全部 healthy
- [ ] 第 4 步：`backend-migrate` 退出码 0，RLS 应用
- [ ] 第 5 步：backend/frontend healthy，`/health/ready` 返回 ready
- [ ] 第 6 步：`COMPOSE_VERIFY=PASS`
- [ ] 第 7 步：`VERIFY_PRODUCTION=PASS`
- [ ] 第 8 步：`RLS_CHECK=PASS`，跨租户读写删全拒绝
- [ ] 第 9 步：`RESTORE_DRILL=PASS`，记录 RTO/RPO

未满足以上全部条件时，阶段 A 状态为 **BLOCKED / PARTIAL**，不得进入阶段 B。