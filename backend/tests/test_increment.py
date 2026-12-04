"""本轮增量闭环测试：修复/复测、画像、拓扑/链路、工具注册、规划队列、知识检索。

全部基于本地 SQLite 合成数据；不连接外部数据设施，不发起真实探测。
"""


def _first_asset_id(client, headers):
    resp = client.get("/api/v1/assets", headers=headers)
    assert resp.status_code == 200
    return resp.json()["data"]["items"][0]["id"]


def _create_risk(client, headers, title):
    resp = client.post(
        "/api/v1/blue/risks",
        headers=headers,
        json={"title": title, "severity": "medium", "category": "configuration", "description": "增量测试风险"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["data"]["id"]


# ---------- 蓝方修复 + 复测闭环 ----------

def test_remediation_retest_passed(client, auth_headers):
    risk_id = _create_risk(client, auth_headers, "闭环-复测通过风险")

    rem = client.post(
        "/api/v1/blue/remediations", headers=auth_headers,
        json={"risk_id": risk_id, "title": "加固配置项", "steps": [
            {"action": "收紧访问策略", "detail": "最小权限", "target": "配置"}]},
    )
    assert rem.status_code == 201, rem.text
    rem_id = rem.json()["data"]["id"]

    done = client.patch(
        f"/api/v1/blue/remediations/{rem_id}/status", headers=auth_headers,
        json={"status": "completed", "note": "修复完成"},
    )
    assert done.status_code == 200, done.text

    retest = client.post(
        "/api/v1/blue/retests", headers=auth_headers,
        json={"risk_id": risk_id, "remediation_id": rem_id, "result_summary": "回归验证"},
    )
    assert retest.status_code == 201, retest.text
    retest_id = retest.json()["data"]["id"]

    decision = client.post(
        f"/api/v1/blue/retests/{retest_id}/decision", headers=auth_headers,
        json={"conclusion": "passed", "note": "复测通过"},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["data"]["conclusion"] == "passed"

    risk = client.get(f"/api/v1/blue/risks/{risk_id}", headers=auth_headers)
    assert risk.json()["data"]["status"] == "resolved"


def test_remediation_retest_failed_reopens(client, auth_headers):
    risk_id = _create_risk(client, auth_headers, "闭环-复测未通过风险")
    rem = client.post(
        "/api/v1/blue/remediations", headers=auth_headers,
        json={"risk_id": risk_id, "title": "补充检测规则"},
    )
    rem_id = rem.json()["data"]["id"]
    client.patch(f"/api/v1/blue/remediations/{rem_id}/status", headers=auth_headers,
                 json={"status": "completed"})
    retest = client.post("/api/v1/blue/retests", headers=auth_headers,
                         json={"risk_id": risk_id, "remediation_id": rem_id})
    retest_id = retest.json()["data"]["id"]
    decision = client.post(
        f"/api/v1/blue/retests/{retest_id}/decision", headers=auth_headers,
        json={"conclusion": "failed", "note": "仍存在残余风险", "residual_risk": "规则可被绕过"},
    )
    assert decision.status_code == 200, decision.text
    risk = client.get(f"/api/v1/blue/risks/{risk_id}", headers=auth_headers)
    assert risk.json()["data"]["status"] == "reopened"


# ---------- 资产画像 ----------

def test_profile_upsert_and_get(client, auth_headers):
    asset_id = _first_asset_id(client, auth_headers)
    upsert = client.post(
        "/api/v1/red/assets/profiles", headers=auth_headers,
        json={"asset_id": asset_id, "risk_summary": "演示画像",
              "snapshot": {"basic_info": {"host": "demo-web-01"}, "risk_list": []}},
    )
    assert upsert.status_code == 201, upsert.text
    profile_id = upsert.json()["data"]["profile_id"]

    got = client.get(f"/api/v1/red/assets/profiles/{profile_id}", headers=auth_headers)
    assert got.status_code == 200, got.text
    assert got.json()["data"]["asset_id"] == asset_id


# ---------- 拓扑 / 攻击链路 ----------

def test_topology_and_attack_graph(client, auth_headers):
    topo = client.get("/api/v1/assets/topology", headers=auth_headers)
    assert topo.status_code == 200
    body = topo.json()["data"]
    assert "nodes" in body and "edges" in body

    graph = client.get("/api/v1/red/attack-graph", headers=auth_headers)
    assert graph.status_code == 200
    assert "nodes" in graph.json()["data"]


# ---------- 工具注册中心 ----------

def test_tool_register_and_contract(client, auth_headers):
    reg = client.post(
        "/api/v1/tools", headers=auth_headers,
        json={"tool_key": "cfg-reviewer", "name": "配置核查器", "category": "configuration_review"},
    )
    assert reg.status_code in (201, 422), reg.text

    listing = client.get("/api/v1/tools", headers=auth_headers)
    assert listing.status_code == 200
    keys = [t["tool_key"] for t in listing.json()["data"]["items"]]
    assert "cfg-reviewer" in keys

    cats = client.get("/api/v1/tools/categories", headers=auth_headers)
    assert cats.status_code == 200
    contract = client.get("/api/v1/tools/contract", headers=auth_headers)
    assert contract.status_code == 200
    assert "input" in contract.json()["data"]


# ---------- 规划队列 ----------

def test_plan_queue_groups(client, auth_headers):
    asset_id = _first_asset_id(client, auth_headers)
    create = client.post(
        "/api/v1/agents/plans", headers=auth_headers,
        json={"name": "队列测试规划", "objective": "核查授权资产配置", "asset_ids": [asset_id],
              "task_type": "configuration_review", "authorization_version": 1,
              "constraints": {"non_intrusive_only": True}},
    )
    assert create.status_code in (200, 202), create.text
    plan_id = create.json()["data"]["plan_id"]

    queue = client.get(f"/api/v1/agents/plans/{plan_id}/queue", headers=auth_headers)
    assert queue.status_code == 200, queue.text
    data = queue.json()["data"]
    assert data["plan_id"] == plan_id
    assert len(data["queue_groups"]) >= 1
    total = sum(len(g["tasks"]) for g in data["queue_groups"])
    assert total >= 1


# ---------- 知识结构化检索 ----------

def test_source_search_structure(client, auth_headers):
    resp = client.post("/api/v1/knowledge/source-search", headers=auth_headers, json={"query": ""})
    assert resp.status_code == 200
    body = resp.json()["data"]
    assert "results" in body
    assert "extraction_prompt" in body

