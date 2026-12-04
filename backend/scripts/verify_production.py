#!/usr/bin/env python3
"""生产环境接口/依赖验收：登录、健康、版本、服务健康、连接器、沙箱、监控。

该脚本只做只读/健康检查，不执行攻击动作。输出 JSON 证据，不输出令牌或口令。
用法（在 backend 目录）：
  BASE_URL=http://127.0.0.1:8000 ADMIN_USERNAME=admin ADMIN_PASSWORD=... \
    python scripts/verify_production.py --check-connectors --output verification-report.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import httpx


def _rec(checks: list, name: str, status: str, detail: str, **extra) -> None:
    checks.append({"name": name, "status": status, "detail": detail, **extra})


def _request(client: httpx.Client, method: str, path: str, token: str | None, **kwargs):
    headers = kwargs.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.request(method, path, headers=headers, **kwargs)


def _get(client: httpx.Client, path: str, token: str | None = None, **kwargs):
    return _request(client, "GET", path, token, **kwargs)


def _post(client: httpx.Client, path: str, token: str | None = None, **kwargs):
    return _request(client, "POST", path, token, **kwargs)


def _ok_data(resp):
    if resp.status_code >= 400:
        return None
    try:
        body = resp.json()
    except ValueError:
        return None
    return body.get("data", body) if isinstance(body, dict) else body


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.getenv("BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--username",
                        default=os.getenv("ADMIN_USERNAME") or os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin"))
    parser.add_argument("--password",
                        default=os.getenv("ADMIN_PASSWORD") or os.getenv("BOOTSTRAP_ADMIN_PASSWORD", ""))
    parser.add_argument("--expect-version", default="1.1.3")
    parser.add_argument("--check-connectors", action="store_true",
                        help="对已启用且配置 base_url 的连接器执行健康检查")
    parser.add_argument("--output", default="verification-report.json")
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    checks: list[dict] = []
    base = args.base_url.rstrip("/")
    started = datetime.now(timezone.utc).isoformat()

    with httpx.Client(base_url=base, timeout=args.timeout, follow_redirects=False) as client:
        for path, name in (("/health/live", "health_live"), ("/health/ready", "health_ready")):
            try:
                resp = _get(client, path)
                _rec(checks, name, "PASS" if resp.status_code == 200 else "FAIL",
                     f"HTTP {resp.status_code}")
            except Exception as exc:  # noqa: BLE001
                _rec(checks, name, "FAIL", f"{exc.__class__.__name__}")

        try:
            data = _ok_data(_get(client, "/api/v1/system/version"))
            if not data:
                _rec(checks, "version", "FAIL", "版本接口无有效响应")
            else:
                actual = str(data.get("application_version", ""))
                _rec(checks, "version", "PASS" if actual == args.expect_version else "FAIL",
                     f"application_version={actual}, expected={args.expect_version}", version=actual)
        except Exception as exc:  # noqa: BLE001
            _rec(checks, "version", "FAIL", f"{exc.__class__.__name__}")

        token: str | None = None
        try:
            resp = _post(client, "/api/v1/auth/login",
                         json={"username": args.username, "password": args.password})
            if resp.status_code == 200:
                data = _ok_data(resp) or {}
                token = data.get("access_token")
                _rec(checks, "login", "PASS" if token else "FAIL",
                     "登录成功" if token else "登录成功但没有 access_token")
            else:
                _rec(checks, "login", "BLOCKED",
                     f"HTTP {resp.status_code}；检查管理员口令/引导配置")
        except Exception as exc:  # noqa: BLE001
            _rec(checks, "login", "BLOCKED", f"{exc.__class__.__name__}")

    if token:
        with httpx.Client(base_url=base, timeout=args.timeout, follow_redirects=False) as client:
            try:
                resp = _get(client, "/api/v1/policy/security-stack", token)
                data = _ok_data(resp) or {}
                items = data.get("items", []) if isinstance(data, dict) else []
                _rec(checks, "security_stack",
                     "PASS" if resp.status_code == 200 and len(items) >= 10 else "FAIL",
                     f"items={len(items)}, version={data.get('version') if isinstance(data, dict) else ''}")
            except Exception as exc:  # noqa: BLE001
                _rec(checks, "security_stack", "FAIL", f"{exc.__class__.__name__}")

            try:
                resp = _get(client, "/api/v1/system/services", token)
                items = _ok_data(resp)
                if not isinstance(items, list):
                    _rec(checks, "services", "FAIL", f"HTTP {resp.status_code}，响应不是列表")
                else:
                    for item in items:
                        name = str(item.get("name"))
                        if not item.get("configured"):
                            _rec(checks, f"service_{name}", "BLOCKED",
                                 str(item.get("detail") or "未配置"))
                        elif item.get("healthy"):
                            _rec(checks, f"service_{name}", "PASS",
                                 str(item.get("detail") or "healthy"))
                        else:
                            _rec(checks, f"service_{name}", "FAIL",
                                 str(item.get("detail") or "configured but unhealthy"))
            except Exception as exc:  # noqa: BLE001
                _rec(checks, "services", "FAIL", f"{exc.__class__.__name__}")

            try:
                resp = _get(client, "/api/v1/sandbox/status", token)
                data = _ok_data(resp) or {}
                state = str(data.get("status", "unknown")) if isinstance(data, dict) else "unknown"
                _rec(checks, "sandbox",
                     "PASS" if state == "online" else ("BLOCKED" if state == "unconfigured" else "FAIL"),
                     f"status={state}; {data.get('detail', '') if isinstance(data, dict) else ''}")
            except Exception as exc:  # noqa: BLE001
                _rec(checks, "sandbox", "FAIL", f"{exc.__class__.__name__}")

            try:
                resp = _get(client, "/api/v1/monitoring/platform", token)
                _rec(checks, "observability", "PASS" if resp.status_code == 200 else "FAIL",
                     f"HTTP {resp.status_code}")
            except Exception as exc:  # noqa: BLE001
                _rec(checks, "observability", "FAIL", f"{exc.__class__.__name__}")

            if args.check_connectors:
                try:
                    resp = _get(client, "/api/v1/connectors", token)
                    data = _ok_data(resp) or {}
                    rows = data.get("items", []) if isinstance(data, dict) else []
                    configured = [r for r in rows if r.get("enabled") and r.get("base_url")]
                    if not configured:
                        _rec(checks, "connectors", "BLOCKED",
                             f"模板 {len(rows)} 个，但没有已启用且配置 base_url 的连接器")
                    for row in configured:
                        cid = row.get("connector_id") or row.get("id")
                        name = row.get("connector_key") or row.get("name") or cid
                        try:
                            hresp = _post(client, f"/api/v1/connectors/{cid}/health", token)
                            hdata = _ok_data(hresp) or {}
                            state = str(hdata.get("status", "")) if isinstance(hdata, dict) else ""
                            _rec(checks, f"connector_{name}",
                                 "PASS" if state == "healthy" else "FAIL",
                                 f"status={state}; HTTP {hresp.status_code}")
                        except Exception as exc:  # noqa: BLE001
                            _rec(checks, f"connector_{name}", "FAIL", f"{exc.__class__.__name__}")
                except Exception as exc:  # noqa: BLE001
                    _rec(checks, "connectors", "FAIL", f"{exc.__class__.__name__}")
    else:
        _rec(checks, "authenticated_checks", "BLOCKED", "登录失败，跳过需要鉴权的检查")

    failures = [c for c in checks if c["status"] == "FAIL"]
    blocked = [c for c in checks if c["status"] == "BLOCKED"]
    overall = "FAIL" if failures else ("PARTIAL" if blocked else "PASS")
    report = {
        "status": overall,
        "base_url": base,
        "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "summary": {
            "total": len(checks),
            "passed": sum(1 for c in checks if c["status"] == "PASS"),
            "failed": len(failures),
            "blocked": len(blocked),
        },
        "note": "只验证当前环境实际响应；BLOCKED 不等于失败，也不等于通过。",
    }
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print(f"VERIFY_PRODUCTION={overall} output={args.output} passed={report['summary']['passed']} "
          f"failed={report['summary']['failed']} blocked={report['summary']['blocked']}")
    for item in checks:
        print(f"  [{item['status']}] {item['name']}: {item['detail']}")
    return 0 if overall == "PASS" else (1 if overall == "FAIL" else 2)


if __name__ == "__main__":
    sys.exit(main())

