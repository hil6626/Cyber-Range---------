#!/usr/bin/env python3
"""PostgreSQL RLS 真实校验（跨组织读写删 + 策略/角色属性）。

只读取表名、策略数量与测试行，不输出连接串/口令。
用法（在 backend 目录，已安装 psycopg）：
  DATABASE_ADMIN_URL=... APP_DATABASE_URL=... python scripts/verify_rls.py --json
可选：
  --admin-url / --app-url
退出码：0 PASS；1 FAIL；2 BLOCKED（缺配置/无法连接）
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

EXEMPT_TABLES = {"users", "roles", "user_roles", "permissions", "role_permissions"}


def _dsn(url: str) -> str:
    return (url.replace("postgresql+psycopg://", "postgresql://")
            .replace("postgresql+asyncpg://", "postgresql://"))


def _blocked(message: str) -> dict:
    return {"status": "BLOCKED", "detail": message, "checks": []}


def _fail(message: str, checks: list | None = None) -> dict:
    return {"status": "FAIL", "detail": message, "checks": checks or []}


def _check_roles(conn) -> list[dict]:
    row = conn.execute(
        "SELECT current_user, current_database(), rolsuper, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    if not row:
        return [{"name": "app_role", "status": "FAIL", "detail": "无法读取当前角色属性"}]
    user, _database, is_super, bypass = row
    checks = [
        {"name": "app_role", "status": "PASS" if not is_super else "FAIL",
         "detail": f"current_user={user}, rolsuper={is_super}"},
        {"name": "app_bypass_rls", "status": "PASS" if not bypass else "FAIL",
         "detail": f"rolbypassrls={bypass}"},
    ]
    return checks


def _check_policies(admin) -> list[dict]:
    rows = admin.execute(
        """
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
               (SELECT count(*) FROM pg_policies p
                WHERE p.schemaname='public' AND p.tablename=c.relname) AS policy_count
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname='public' AND c.relkind='r'
          AND EXISTS (
            SELECT 1 FROM information_schema.columns col
            WHERE col.table_schema='public' AND col.table_name=c.relname
              AND col.column_name='organization_id'
          )
        ORDER BY c.relname
        """
    ).fetchall()
    missing = [r[0] for r in rows if r[0] not in EXEMPT_TABLES
               and (not r[1] or not r[2] or r[3] < 1)]
    if not rows:
        return [{"name": "rls_policies", "status": "FAIL", "detail": "没有发现 organization_id 表"}]
    return [{
        "name": "rls_policies",
        "status": "PASS" if not missing else "FAIL",
        "detail": f"tables={len(rows)}, missing_or_not_forced={missing[:10]}",
    }]


def _set_org(conn, org_id: str) -> None:
    conn.execute("SELECT set_config('app.organization_id', %s, true)", (org_id,))


def _run_cross_tenant(app, org_a: str, org_b: str) -> list[dict]:
    marker = f"rls_probe_{uuid.uuid4().hex}"
    asset_a = str(uuid.uuid4())
    asset_b = str(uuid.uuid4())
    checks: list[dict] = []
    insert_sql = (
        "INSERT INTO assets "
        "(id, organization_id, name, hostname, ip_address, asset_type, environment, "
        " status, criticality, description) "
        "VALUES (%s, %s, %s, '', '', 'host', 'internal', 'active', 'low', %s)"
    )
    try:
        with app.transaction():
            _set_org(app, org_a)
            app.execute(insert_sql, (asset_a, org_a, marker, "rls_probe_a"))
        checks.append({"name": "insert_org_a", "status": "PASS", "detail": "org A 写入成功"})

        with app.transaction():
            _set_org(app, org_b)
            hidden = app.execute(
                "SELECT count(*) FROM assets WHERE name = %s", (marker,)
            ).fetchone()[0]
            checks.append({"name": "org_b_cannot_see_a", "status": "PASS" if hidden == 0 else "FAIL",
                           "detail": f"org B 看到 org A 行数={hidden}"})
            app.execute(insert_sql, (asset_b, org_b, marker + "_b", "rls_probe_b"))

        with app.transaction():
            _set_org(app, org_a)
            hidden_b = app.execute(
                "SELECT count(*) FROM assets WHERE name = %s", (marker + "_b",)
            ).fetchone()[0]
            checks.append({"name": "org_a_cannot_see_b", "status": "PASS" if hidden_b == 0 else "FAIL",
                           "detail": f"org A 看到 org B 行数={hidden_b}"})
            updated = app.execute(
                "UPDATE assets SET description='rls_should_not_update' WHERE id = %s", (asset_b,)
            ).rowcount
            deleted = app.execute("DELETE FROM assets WHERE id = %s", (asset_b,)).rowcount
            checks.append({"name": "org_a_cannot_update_b", "status": "PASS" if updated == 0 else "FAIL",
                           "detail": f"越权更新行数={updated}"})
            checks.append({"name": "org_a_cannot_delete_b", "status": "PASS" if deleted == 0 else "FAIL",
                           "detail": f"越权删除行数={deleted}"})
    finally:
        # 每个清理都在自己的事务/上下文中执行；删除失败不覆盖主检查结果。
        for org, asset in ((org_a, asset_a), (org_b, asset_b)):
            try:
                with app.transaction():
                    _set_org(app, org)
                    app.execute("DELETE FROM assets WHERE id = %s", (asset,))
            except Exception:  # noqa: BLE001
                pass
    return checks


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default=os.getenv("DATABASE_ADMIN_URL", ""))
    parser.add_argument("--app-url", default=os.getenv("APP_DATABASE_URL", ""))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if psycopg is None:
        result = _blocked("未安装 psycopg")
    elif not args.admin_url or not args.app_url:
        result = _blocked("缺少 DATABASE_ADMIN_URL 或 APP_DATABASE_URL")
    else:
        try:
            admin = psycopg.connect(_dsn(args.admin_url), connect_timeout=10)
            app = psycopg.connect(_dsn(args.app_url), connect_timeout=10)
        except Exception as exc:  # noqa: BLE001
            result = _blocked(f"数据库连接失败: {exc.__class__.__name__}")
        else:
            try:
                checks = _check_roles(app) + _check_policies(admin)
                if all(c["status"] == "PASS" for c in checks):
                    checks += _run_cross_tenant(app, str(uuid.uuid4()), str(uuid.uuid4()))
                failed = [c for c in checks if c["status"] != "PASS"]
                result = {"status": "FAIL" if failed else "PASS",
                          "detail": "跨组织读写删隔离验证" if not failed else "存在失败检查",
                          "checks": checks}
            except Exception as exc:  # noqa: BLE001
                result = _fail(f"RLS 校验异常: {exc.__class__.__name__}: {str(exc)[:200]}")
            finally:
                admin.close()
                app.close()

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"RLS_CHECK={result['status']} {result['detail']}")
        for item in result.get("checks", []):
            print(f"  [{item['status']}] {item['name']}: {item['detail']}")
    return 0 if result["status"] == "PASS" else (1 if result["status"] == "FAIL" else 2)


if __name__ == "__main__":
    sys.exit(main())
