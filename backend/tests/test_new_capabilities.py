"""本轮补齐能力的回归测试：拓扑语义、链路阶段、知识源过滤、任务模型绑定、审计导出。

全部使用本地 SQLite 合成数据与本地目录镜像，不访问外部网络。
"""
import json
from pathlib import Path


def _asset_id(client, headers):
    items = client.get("/api/v1/assets", headers=headers).json()["data"]["items"]
    assert items
    return items[0]["id"]


def test_topology_role_and_edge_semantics(client, auth_headers):
    resp = client.get("/api/v1/assets/topology", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["nodes"], "拓扑节点为空"
    asset_nodes = [n for n in data["nodes"] if n["type"] == "asset"]
    assert asset_nodes
    for node in asset_nodes:
        assert node["role"] in ("gateway", "web", "backend", "endpoint", "service", "marker")
        assert "authorization" in node and "state" in node["authorization"]
        assert isinstance(node["risk_count"], int)
    kinds = {e["kind"] for e in data["edges"]}
    assert kinds <= {"business", "verified", "possible", "unprobed"}
    assert "summary" in data and "legend" in data


def test_topology_risk_node_reflects_risk_record(client, auth_headers):
    asset_id = _asset_id(client, auth_headers)
    create = client.post("/api/v1/blue/risks", headers=auth_headers, json={
        "title": "拓扑用风险", "severity": "high", "category": "configuration",
        "asset_id": asset_id, "description": "用于验证风险节点入图",
    })
    assert create.status_code == 201, create.text
    data = client.get("/api/v1/assets/topology", headers=auth_headers).json()["data"]
    risk_nodes = [n for n in data["nodes"] if n["type"] == "risk"]
    assert risk_nodes, "风险应映射为图节点"
    assert any(e["kind"] in ("verified", "possible") for e in data["edges"])


def test_attack_graph_stage_and_status(client, auth_headers):
    asset_id = _asset_id(client, auth_headers)
    create = client.post("/api/v1/agents/plans", headers=auth_headers, json={
        "name": "链路阶段校验", "objective": "校验配置基线",
        "asset_ids": [asset_id], "task_type": "configuration_review",
        "authorization_version": 1,
        "constraints": {"non_intrusive_only": True, "require_evidence": True},
    })
    assert create.status_code in (200, 202), create.text
    resp = client.get("/api/v1/red/attack-graph", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert len(data["stages"]) == 6
    tasks = [n for n in data["nodes"] if n["type"] == "task"]
    for task in tasks:
        assert 1 <= task["stage"] <= 6
        assert task["status"] in ("reasoning", "running", "success", "failed", "bypassed")
        assert "evidence_count" in task
        assert task.get("plan_id")
    plans = [n for n in data["nodes"] if n["type"] == "plan"]
    assert any(p.get("data", {}).get("timeline") is not None for p in plans)


def test_knowledge_repo_filters_and_job_log(client, auth_headers, tmp_path: Path):
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "tests").mkdir(parents=True)
    (repo_dir / "node_modules").mkdir(parents=True)
    (repo_dir / "src" / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
    (repo_dir / "src" / "readme.md").write_text("# doc\n", encoding="utf-8")
    (repo_dir / "tests" / "test_app.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
    (repo_dir / "node_modules" / "dep.js").write_text("module.exports = 1\n", encoding="utf-8")

    created = client.post("/api/v1/knowledge/repositories", headers=auth_headers, json={
        "name": "本地镜像过滤校验", "repository_url": str(repo_dir),
        "branch": "main", "sync_mode": "incremental",
        "file_include": ".py", "file_exclude": "tests/,node_modules/",
        "max_depth": 4, "auto_sync": False, "sync_interval_hours": 24,
    })
    assert created.status_code == 201, created.text
    repo_id = created.json()["data"]["repository_id"]

    updated = client.put(f"/api/v1/knowledge/repositories/{repo_id}", headers=auth_headers,
                         json={"file_exclude": "tests/,node_modules/,readme.md"})
    assert updated.status_code == 200, updated.text
    assert "readme.md" in updated.json()["data"]["file_exclude"]

    sync = client.post(f"/api/v1/knowledge/repositories/{repo_id}/sync", headers=auth_headers)
    assert sync.status_code == 202, sync.text
    job_id = sync.json()["data"]["job_id"]

    job = client.get(f"/api/v1/knowledge/jobs/{job_id}", headers=auth_headers).json()["data"]
    assert job["status"] == "completed", job
    result = job["result"]
    assert result["filters"]["include"] == ".py"
    assert result["files"] == 1, f"过滤后应只剩 src/app.py: {result}"

    docs = client.get(f"/api/v1/knowledge/documents?repository_id={repo_id}",
                      headers=auth_headers).json()["data"]
    assert [d["file_path"] for d in docs] == ["src/app.py"], docs
    assert docs[0]["review_status"] == "pending"

    jobs = client.get(f"/api/v1/knowledge/repositories/{repo_id}/jobs",
                      headers=auth_headers).json()["data"]
    assert jobs and jobs[0]["job_id"] == job_id


def test_knowledge_auto_sync_tick(client, auth_headers, tmp_path: Path):
    """自动同步巡检：从未同步且 auto_sync=True 的仓库应被触发并生成任务。"""
    repo_dir = tmp_path / "auto"
    (repo_dir / "pkg").mkdir(parents=True)
    (repo_dir / "pkg" / "main.py").write_text("print('hi')\n", encoding="utf-8")
    created = client.post("/api/v1/knowledge/repositories", headers=auth_headers, json={
        "name": "自动同步校验", "repository_url": str(repo_dir), "branch": "main",
        "sync_mode": "incremental", "file_include": ".py", "max_depth": 4,
        "auto_sync": True, "sync_interval_hours": 24,
    })
    assert created.status_code == 201, created.text
    repo_id = created.json()["data"]["repository_id"]

    from app.services import knowledge_sync_service
    import asyncio
    triggered = asyncio.run(knowledge_sync_service.auto_sync_tick())
    assert any(item["repository_id"] == repo_id for item in triggered), triggered

    jobs = client.get(f"/api/v1/knowledge/repositories/{repo_id}/jobs",
                      headers=auth_headers).json()["data"]
    assert jobs and jobs[0]["status"] == "completed", jobs
    docs = client.get(f"/api/v1/knowledge/documents?repository_id={repo_id}",
                      headers=auth_headers).json()["data"]
    assert [d["file_path"] for d in docs] == ["pkg/main.py"]


def test_sync_failure_writes_local_notification(client, auth_headers, tmp_path: Path):
    created = client.post("/api/v1/knowledge/repositories", headers=auth_headers, json={
        "name": "失败路径校验", "repository_url": str(tmp_path / "not-exist"),
        "branch": "main", "sync_mode": "incremental",
    })
    assert created.status_code == 201, created.text
    repo_id = created.json()["data"]["repository_id"]
    sync = client.post(f"/api/v1/knowledge/repositories/{repo_id}/sync", headers=auth_headers)
    assert sync.status_code == 202
    job_id = sync.json()["data"]["job_id"]
    job = client.get(f"/api/v1/knowledge/jobs/{job_id}", headers=auth_headers).json()["data"]
    assert job["status"] == "failed", job

    notes = client.get("/api/v1/notifications", headers=auth_headers).json()["data"]
    assert any(n["type"] == "knowledge_sync" and "同步失败" in n["title"] for n in notes), notes


def test_task_model_binding_validation_and_persist(client, auth_headers):
    resp = client.get("/api/v1/ai/routing", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert "task_purposes" in data and "source_extraction" in data["task_purposes"]

    bad = client.put("/api/v1/ai/routing", headers=auth_headers,
                     json={"task_model_bindings": {"source_extraction": "not-a-model"}})
    assert bad.status_code == 422, bad.text

    bad_purpose = client.put("/api/v1/ai/routing", headers=auth_headers,
                             json={"task_model_bindings": {"apk_generate": "x"}})
    assert bad_purpose.status_code == 422

    ok = client.put("/api/v1/ai/routing", headers=auth_headers,
                    json={"task_model_bindings": {"source_extraction": None}})
    assert ok.status_code == 200, ok.text
    assert ok.json()["data"]["updated"]["task_model_bindings"] == {}


def test_audit_export_and_retention(client, auth_headers):
    events = client.get("/api/v1/audit/events?limit=5", headers=auth_headers)
    assert events.status_code == 200

    export = client.get("/api/v1/audit/export?limit=50", headers=auth_headers)
    assert export.status_code == 200
    assert "text/csv" in export.headers["content-type"]
    assert "attachment" in export.headers["content-disposition"]
    assert export.text.splitlines()[0].startswith("时间,事件类型")

    retention = client.get("/api/v1/audit/retention", headers=auth_headers)
    assert retention.status_code == 200
    assert set(retention.json()["data"]["options"]) == {0, 7, 30, 90}

    invalid = client.put("/api/v1/audit/retention", headers=auth_headers,
                         json={"retention_days": 15})
    assert invalid.status_code == 422, invalid.text

    set_ok = client.put("/api/v1/audit/retention", headers=auth_headers,
                        json={"retention_days": 90})
    assert set_ok.status_code == 200
    assert set_ok.json()["data"]["retention_days"] == 90

    dry = client.post("/api/v1/audit/retention/purge", headers=auth_headers,
                      json={"dry_run": True})
    assert dry.status_code == 200, dry.text
    assert dry.json()["data"]["dry_run"] is True
    assert dry.json()["data"]["purged"] == 0

    client.put("/api/v1/audit/retention", headers=auth_headers, json={"retention_days": 0})
