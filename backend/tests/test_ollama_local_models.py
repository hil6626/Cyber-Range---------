"""本地 Ollama 模型能力测试：目录、名称安全、状态接口与默认绑定。

测试不连接真实 Ollama；真实下载/推理由 ``scripts/verify_ollama_local.py`` 在本机执行并留证。
"""
import asyncio

import pytest

from app.services import ollama_service


def test_catalog_has_preinstalled_and_embedding_models():
    catalog = ollama_service.catalog()
    names = {item["name"] for item in catalog}
    assert "qwen2.5:3b" in names
    assert "nomic-embed-text" in names
    preinstalled = next(item for item in catalog if item["name"] == "qwen2.5:3b")
    assert preinstalled["type"] == "chat"
    assert preinstalled["preinstalled"] is True
    assert preinstalled["size_bytes"] > 1_000_000_000
    assert all(item["description"] and item["size_label"] for item in catalog)


def test_model_name_validation_blocks_shell_metacharacters():
    assert ollama_service.validate_model_name("qwen2.5:3b") == "qwen2.5:3b"
    assert ollama_service.validate_model_name("library/llama3.2:3b") == "library/llama3.2:3b"
    with pytest.raises(Exception) as exc:
        ollama_service.validate_model_name("qwen; Remove-Item C:\\")
    assert getattr(exc.value, "code", "") == "VALIDATION_ERROR"


def test_status_reports_offline_without_faking_online(monkeypatch):
    async def offline(path, timeout=3.0, method="GET", payload=None):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(ollama_service, "_request", offline)
    status = asyncio.run(ollama_service.status())
    assert status["running"] is False
    assert status["models"] == []
    assert status["error"]


def test_status_endpoint_exposes_catalog_and_jobs(client, auth_headers, monkeypatch):
    async def fake_status():
        return {
            "base_url": "http://127.0.0.1:11434", "binary": "C:/Ollama/ollama.exe",
            "binary_source": "user-install", "installed": True, "running": True,
            "version": "0.40.19", "managed": False, "models_dir": "C:/Users/test/.ollama/models",
            "error": "", "models": [{
                "name": "qwen2.5:3b", "model": "qwen2.5:3b", "size_bytes": 1_900_000_000,
                "digest": "sha256:test", "modified_at": "2026-12-04T00:00:00Z",
                "family": "qwen2", "parameter_size": "3B", "quantization": "Q4_K_M",
            }],
        }

    monkeypatch.setattr(ollama_service, "status", fake_status)
    resp = client.get("/api/v1/ai/ollama/status", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["running"] is True
    assert data["version"] == "0.40.19"
    assert len(data["catalog"]) >= 8
    qwen = next(row for row in data["catalog"] if row["name"] == "qwen2.5:3b")
    assert qwen["installed"] is True
    assert "jobs" in data


def test_default_model_binds_all_analysis_purposes(client, auth_headers, monkeypatch):
    async def fake_status():
        return {"running": True, "models": [{"name": "qwen2.5:3b"}], "error": ""}

    monkeypatch.setattr(ollama_service, "status", fake_status)
    resp = client.post("/api/v1/ai/ollama/default", headers=auth_headers,
                       json={"model": "qwen2.5:3b", "model_type": "chat", "bind_tasks": True})
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["bind_tasks"] is True
    routing = client.get("/api/v1/ai/routing", headers=auth_headers).json()["data"]
    assert set(routing["task_bindings"].keys()) == {
        "source_extraction", "vuln_reasoning", "sample_analysis", "defense_plan", "report_summary",
    }
    assert set(routing["task_bindings"].values()) == {data["model_id"]}


def test_default_rejects_uninstalled_model(client, auth_headers, monkeypatch):
    async def fake_status():
        return {"running": True, "models": [], "error": ""}

    monkeypatch.setattr(ollama_service, "status", fake_status)
    resp = client.post("/api/v1/ai/ollama/default", headers=auth_headers,
                       json={"model": "qwen2.5:7b", "model_type": "chat", "bind_tasks": True})
    assert resp.status_code == 422
    assert resp.json()["code"] == "VALIDATION_ERROR"


def test_probe_failure_is_explicit_service_unavailable(client, auth_headers, monkeypatch):
    async def fail_probe(model, prompt):
        raise ConnectionError("refused")

    monkeypatch.setattr(ollama_service, "probe_chat", fail_probe)
    resp = client.post("/api/v1/ai/ollama/probe", headers=auth_headers,
                       json={"model": "qwen2.5:3b", "mode": "chat", "prompt": "测试"})
    assert resp.status_code == 503
    assert resp.json()["code"] == "OLLAMA_PROBE_FAILED"
