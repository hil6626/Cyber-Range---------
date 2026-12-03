"""本地冒烟测试：启动应用生命周期，走通登录→资产→规划→审批→风险→审计主流程。

运行：backend 目录下 `.venv/Scripts/python.exe scripts/smoke_test.py`
仅使用本地 SQLite 合成数据；不连接任何外部 PG/Redis/Qdrant/Neo4j/S3。
"""
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

results: list[tuple[str, str, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    results.append((name, "PASS" if cond else "FAIL", detail[:160]))


def main() -> int:
    with TestClient(app) as client:
        r = client.get("/health/live")
        check("health-live", r.status_code == 200, r.text[:120])

        r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@123456"})
        check("login", r.status_code == 200, r.text[:200])
        if r.status_code != 200:
            return _finish()
        token = r.json()["data"]["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        r = client.get("/api/v1/auth/me", headers=headers)
        check("me", r.status_code == 200, r.text[:160])

        r = client.get("/api/v1/assets", headers=headers)
        check("assets-list", r.status_code == 200,
              f"total={r.json().get('data', {}).get('pagination', {}).get('total')}")
        asset_id = r.json()["data"]["items"][0]["id"]

        r = client.post("/api/v1/agents/plans", headers=headers, json={
            "name": "示例安全配置核查",
            "objective": "检查授权资产的安全配置与风险状态",
            "asset_ids": [asset_id],
            "task_type": "configuration_review",
            "authorization_version": 1,
            "constraints": {"non_intrusive_only": True, "require_evidence": True,
                            "require_human_approval": True},
        })
        check("plan-create", r.status_code in (200, 202), r.text[:200])
        plan = r.json()["data"]
        plan_id, version = plan["plan_id"], plan["version"]

        r = client.post(f"/api/v1/agents/plans/{plan_id}/approve", headers=headers,
                        json={"expected_version": version, "comment": "演示审批"})
        check("plan-approve", r.status_code == 200, r.text[:200])

        r = client.get("/api/v1/agents/plans", headers=headers)
        check("plans-list", r.status_code == 200)

        r = client.post("/api/v1/blue/risks", headers=headers, json={
            "title": "示例配置异常", "severity": "medium", "category": "configuration",
            "asset_id": asset_id, "description": "演示风险记录",
        })
        check("risk-create", r.status_code == 201, r.text[:200])

        r = client.get("/api/v1/blue/risks", headers=headers)
        check("risks-list", r.status_code == 200)

        r = client.get("/api/v1/system/services", headers=headers)
        check("system-services", r.status_code == 200)

        r = client.get("/api/v1/audit/events", headers=headers)
        check("audit-events", r.status_code == 200)

        # 负向：错误密码应被拒绝
        r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
        check("login-bad-password-rejected", r.status_code == 401, r.text[:160])

    return _finish()


def _finish() -> int:
    print("\n=== 冒烟测试结果 ===")
    failed = 0
    for name, status, detail in results:
        print(f"[{status}] {name} {('- ' + detail) if detail else ''}")
        if status == "FAIL":
            failed += 1
    print(f"\n合计 {len(results)} 项，失败 {failed} 项")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
