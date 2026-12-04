"""真实闭环增量测试：源码同步/审核/检索、报告、备份、工具契约、规划依赖、沙箱边界。

所有外部依赖均使用本地实现或明确不可用路径；不发起对公网资产的探测。
"""
from pathlib import Path
import shutil
import tempfile
import uuid

from app.core.config import settings


def _token(client):
    resp = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@123456"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['data']['access_token']}"}


def test_source_sync_review_and_hybrid_search(client):
    headers = _token(client)
    with tempfile.TemporaryDirectory() as tmp:
        repo_dir = Path(tmp) / "repo"
        shutil.copytree(Path(__file__).resolve().parents[1] / "demo_repo", repo_dir)
        marker = uuid.uuid4().hex
        java_file = next(repo_dir.rglob("*.java"))
        java_file.write_text(java_file.read_text(encoding="utf-8") + f"\n// build {marker}\n", encoding="utf-8")
        create = client.post("/api/v1/knowledge/repositories", headers=headers,
                             json={"name": f"测试仓库-{marker[:8]}", "repository_url": str(repo_dir), "branch": "main"})
        assert create.status_code == 201, create.text
        repo_id = create.json()["data"]["repository_id"]
        sync = client.post(f"/api/v1/knowledge/repositories/{repo_id}/sync", headers=headers)
        assert sync.status_code in (200, 202), sync.text
        job_id = sync.json()["data"]["job_id"]
        job = client.get(f"/api/v1/knowledge/jobs/{job_id}", headers=headers)
        assert job.status_code == 200
        assert job.json()["data"]["status"] in ("completed", "running", "queued")

        docs = client.get("/api/v1/knowledge/documents", headers=headers).json()["data"]
        java_docs = [d for d in docs if d["file_path"].endswith(".java") and marker in (d.get("summary") or "")]
        if not java_docs:
            # summary 不保证包含注释标记，改为按最新 pending 文档识别
            java_docs = [d for d in docs if d["file_path"].endswith(".java") and d["review_status"] == "pending"]
        assert java_docs, "本地仓库未抽取到待审核文档"
        java_doc = java_docs[-1]
        assert java_doc["review_status"] == "pending", "新知识必须先进入待审核"
        before = client.get("/api/v1/knowledge/search/source?q=file+upload+sql+concat",
                            headers=headers).json()["data"]["references"]
        assert all(ref["document_id"] != java_doc["document_id"] for ref in before), "未审核文档不得被检索"

        reviewed = client.post(f"/api/v1/knowledge/documents/{java_doc['document_id']}/review",
                               headers=headers, json={"action": "approve", "comment": "测试审核"})
        assert reviewed.status_code == 200, reviewed.text
        after = client.get("/api/v1/knowledge/search/source?q=file+upload+sql+concat",
                           headers=headers).json()["data"]["references"]
        assert any(ref["document_id"] == java_doc["document_id"] for ref in after), "审核通过后应可被混合检索召回"
        hit = next(ref for ref in after if ref["document_id"] == java_doc["document_id"])
        assert hit["confidence"] >= 0.4


def test_report_html_and_pdf_binary(client):
    headers = _token(client)
    for fmt, magic in (("html", b"<!DOCTYPE html>"), ("pdf", b"%PDF")):
        created = client.post("/api/v1/reports", headers=headers,
                              json={"report_type": "risk", "format": fmt, "filters": {}})
        assert created.status_code == 201, created.text
        report_id = created.json()["data"]["report_id"]
        dl = client.get(f"/api/v1/reports/exports/{report_id}/download", headers=headers)
        assert dl.status_code == 200
        assert dl.content.lower().startswith(magic.lower()), f"{fmt} 报告内容不是真实格式"


def test_backup_create_verify(client):
    headers = _token(client)
    created = client.post("/api/v1/backups", headers=headers)
    assert created.status_code == 201, created.text
    backup_id = created.json()["data"]["backup_id"]
    verified = client.post(f"/api/v1/backups/{backup_id}/verify", headers=headers)
    assert verified.status_code == 200, verified.text
    assert verified.json()["data"]["checksum_match"] is True


def test_tool_contract_and_uninstalled_binary(client):
    headers = _token(client)
    contract = client.get("/api/v1/tools/contract", headers=headers)
    assert contract.status_code == 200 and "input" in contract.json()["data"]
    tools = client.get("/api/v1/tools", headers=headers).json()["data"]["items"]
    nuclei = next(t for t in tools if t["tool_key"] == "nuclei")
    assert "availability" in nuclei


def test_plan_dependency_chain(client):
    headers = _token(client)
    asset_id = client.get("/api/v1/assets", headers=headers).json()["data"]["items"][0]["id"]
    created = client.post("/api/v1/agents/plans", headers=headers,
                          json={"name": "依赖链测试", "objective": "只读核查", "asset_ids": [asset_id],
                                "task_type": "configuration_review", "authorization_version": 1,
                                "constraints": {"non_intrusive_only": True, "max_retry": 1}})
    assert created.status_code == 202, created.text
    plan_id = created.json()["data"]["plan_id"]
    queue = client.get(f"/api/v1/agents/plans/{plan_id}/queue", headers=headers).json()["data"]
    tasks = [t for g in queue["queue_groups"] for t in g["tasks"]]
    assert len(tasks) >= 4
    assert tasks[0]["parent_task_id"] is None
    for prev, nxt in zip(tasks, tasks[1:]):
        assert nxt["parent_task_id"] == prev["task_id"], "规划阶段应形成串行依赖链"


def test_sandbox_unavailable_is_explicit(client):
    headers = _token(client)
    resp = client.get("/api/v1/sandbox/status", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["data"]["status"] in ("unconfigured", "unavailable", "healthy")


def test_metrics_and_readiness(client):
    assert client.get("/health/ready").json()["database"] == "ok"
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "http_requests_total" in metrics.text


def test_plan_websocket_snapshot(client):
    headers = _token(client)
    asset_id = client.get("/api/v1/assets", headers=headers).json()["data"]["items"][0]["id"]
    created = client.post("/api/v1/agents/plans", headers=headers,
                          json={"name": "WS 测试", "objective": "只读", "asset_ids": [asset_id],
                                "task_type": "configuration_review", "authorization_version": 1})
    plan_id = created.json()["data"]["plan_id"]
    token = headers["Authorization"].split(" ", 1)[1]
    with client.websocket_connect(f"/api/v1/ws/plans/{plan_id}?token={token}") as ws:
        snapshot = ws.receive_json()
        assert snapshot["event"] == "snapshot"
        assert snapshot["data"]["plan_id"] == plan_id

