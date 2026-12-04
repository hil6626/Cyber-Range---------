-- PostgreSQL 初始化（仅在空数据卷首次启动时执行）
-- 结构由 Alembic 迁移创建；这里只准备扩展与角色最小权限。
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;

-- 应用账号由 01-create-app-user.sh 以非超级用户创建（NOSUPERUSER / NOBYPASSRLS）
-- 表结构与 RLS 不在本文件创建；必须由 backend-migrate 执行 Alembic 后再应用 RLS。
-- 只读监控账号可按部署环境单独创建，示例：
-- CREATE ROLE monitor LOGIN PASSWORD :'monitor_password';
-- GRANT CONNECT ON DATABASE security_platform TO monitor;
-- GRANT USAGE ON SCHEMA public TO monitor;
-- GRANT SELECT ON ALL TABLES IN SCHEMA public TO monitor;
