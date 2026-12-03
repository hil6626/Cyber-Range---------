"""红方规划 → 审批 → 蓝方风险登记 主流程测试（本地 SQLite 合成数据）。"""


def _first_asset_id(client, headers):
    resp = client.get("/api/v1/assets", headers=headers)
    assert resp.status_code == 200
    items = resp.json()["data"]["items"]
    assert items, "种子资产为空"
    return items[0]["id"]


def test_asset_list_requires_auth(client):
    resp = client.get("/api/v1/assets")
    assert resp.status_code == 401


def test_plan_create_then_approve(client, auth_headers):
    asset_id = _first_asset_id(client, auth_headers)

    create = client.post(
        "/api/v1/agents/plans",
        headers=auth_headers,
        json={
            "name": "测试规划",
            "objective": "校验授权资产配置状态",
            "asset_ids": [asset_id],
            "task_type": "configuration_review",
            "authorization_version": 1,
            "constraints": {"non_intrusive_only": True, "require_evidence": True},
        },
    )
    assert create.status_code in (200, 202), create.text
    plan = create.json()["data"]
    plan_id, version = plan["plan_id"], plan["version"]

    approve = client.post(
        f"/api/v1/agents/plans/{plan_id}/approve",
        headers=auth_headers,
        json={"expected_version": version, "comment": "测试审批"},
    )
    assert approve.status_code == 200, approve.text

    listing = client.get("/api/v1/agents/plans", headers=auth_headers)
    assert listing.status_code == 200


def test_risk_register_and_list(client, auth_headers):
    asset_id = _first_asset_id(client, auth_headers)
    create = client.post(
        "/api/v1/blue/risks",
        headers=auth_headers,
        json={
            "title": "测试风险",
            "severity": "low",
            "category": "configuration",
            "asset_id": asset_id,
            "description": "pytest 登记的合成风险",
        },
    )
    assert create.status_code == 201, create.text
    assert create.json()["data"]["status"] == "open"

    listing = client.get("/api/v1/blue/risks", headers=auth_headers)
    assert listing.status_code == 200


def test_system_services_status(client, auth_headers):
    resp = client.get("/api/v1/system/services", headers=auth_headers)
    assert resp.status_code == 200
