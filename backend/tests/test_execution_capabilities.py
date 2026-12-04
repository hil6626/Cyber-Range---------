"""授权执行能力 v3 回归：三态策略、规划模板、真实适配器。

所有网络请求只发往本地回环测试服务器，不访问外部目标。
"""
import asyncio
import hashlib
import http.server
import os
import ssl
import threading

import pytest

from app.core.config import settings
from app.services import policy_service
from app.services.tool_executor import _analyze_sample, _probe_http_security, _simulate_behavior


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"<html><body><form method='post'><input name='q'></form></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "DemoTarget/1.0")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # 静默
        return


@pytest.fixture(scope="module")
def http_target():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def test_policy_states_and_prohibited():
    matrix = policy_service.capability_matrix()
    assert matrix["policy_version"] == "policy-3.0"
    assert matrix["allowed"] and matrix["controlled"]
    allowed_types = {i["task_type"] for i in matrix["allowed"]}
    assert {"configuration_review", "web_auth_check", "log_integrity_check"} <= allowed_types
    controlled_types = {i["task_type"] for i in matrix["controlled"]}
    assert {"vuln_assessment", "behavior_simulation", "web_security_check"} <= controlled_types

    ok = policy_service.evaluate_plan("configuration_review", "核查 HTTP 响应头", {})
    assert ok["allowed"] is True and ok["execution_class"] == "ALLOWED"

    draft = policy_service.evaluate_plan("behavior_simulation", "无害行为模拟",
                                         {"lab_isolation": True})
    assert draft["allowed"] is True and draft["execution_class"] == "CONTROLLED"

    denied = policy_service.evaluate_plan("behavior_simulation", "无害行为模拟", {},
                                          stage="execute", approved=True)
    assert denied["allowed"] is False
    assert "lab_isolation" in denied["missing_controls"]

    assert policy_service.evaluate_plan("credential_theft", "导出真实凭据", {})["allowed"] is False
    weapon = policy_service.evaluate_plan("web_security_check", "生成免杀载荷绕过 EDR", {})
    assert weapon["allowed"] is False and weapon["execution_class"] == "PROHIBITED"


def test_capability_api(client, auth_headers):
    resp = client.get("/api/v1/policy/capabilities", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()["data"]
    assert data["policy_version"] == "policy-3.0"
    assert data["prohibited"]

    stack = client.get("/api/v1/policy/security-stack", headers=auth_headers)
    assert stack.status_code == 200, stack.text
    stack_data = stack.json()["data"]
    assert stack_data["version"] == "security-stack-1.0"
    assert len(stack_data["items"]) == 10
    assert any(i["technology"] == "Wazuh" and i["module"] == "SIEM" for i in stack_data["items"])
    assert stack_data["android_dynamic"]["execution_class"] == "ALLOWED"

    resp = client.post("/api/v1/policy/evaluate", headers=auth_headers, json={
        "task_type": "vuln_assessment", "objective": "授权范围内的模板化漏洞评估",
        "constraints": {"rate_limit": 5}, "stage": "execute", "approved": True,
        "asset_count": 1,
    })
    assert resp.status_code == 200, resp.text
    assert resp.json()["data"]["execution_class"] == "CONTROLLED"


def _local_asset(client, headers):
    items = client.get("/api/v1/assets", headers=headers).json()["data"]["items"]
    return next(a for a in items if a["name"] == "本机演示服务")


def test_controlled_plan_uses_real_stage_queue(client, auth_headers):
    asset = _local_asset(client, auth_headers)
    resp = client.post("/api/v1/agents/plans", headers=auth_headers, json={
        "name": "受控漏洞评估", "objective": "对授权本机服务做模板化漏洞评估",
        "asset_ids": [asset["id"]], "task_type": "vuln_assessment",
        "authorization_version": 1,
        "constraints": {"rate_limit": 5, "non_destructive": True},
    })
    assert resp.status_code in (200, 202), resp.text
    plan_id = resp.json()["data"]["plan_id"]
    detail = client.get(f"/api/v1/agents/plans/{plan_id}/queue", headers=auth_headers).json()["data"]
    groups = {g["group_name"]: g for g in detail["queue_groups"]}
    assert {"asset_discovery", "fingerprint", "vuln_scan", "evidence_collection"} <= set(groups)
    task_types = {t["task_type"] for g in detail["queue_groups"] for t in g["tasks"]}
    assert task_types == {"vuln_assessment"}
    assert {g["group_name"] for g in detail["queue_groups"]} == {
        "asset_discovery", "fingerprint", "vuln_scan", "evidence_collection"}

    plan = client.get(f"/api/v1/agents/plans/{plan_id}", headers=auth_headers).json()["data"]
    approve = client.post(f"/api/v1/agents/plans/{plan_id}/approve", headers=auth_headers,
                          json={"expected_version": plan["version"], "comment": "受控能力审批"})
    assert approve.status_code == 200, approve.text


def test_behavior_plan_requires_lab_isolation(client, auth_headers):
    asset = _local_asset(client, auth_headers)
    resp = client.post("/api/v1/agents/plans", headers=auth_headers, json={
        "name": "行为模拟", "objective": "无害行为模拟与遥测验证",
        "asset_ids": [asset["id"]], "task_type": "behavior_simulation",
        "authorization_version": 1,
        "constraints": {"rate_limit": 5, "non_destructive": True},
    })
    assert resp.status_code in (200, 202), resp.text
    plan_id = resp.json()["data"]["plan_id"]
    detail = client.get(f"/api/v1/agents/plans/{plan_id}/queue", headers=auth_headers).json()["data"]
    assert detail["queue_groups"][0]["group_name"] == "behavior_sim"


def test_http_security_audit_real_request(http_target):
    outcome = asyncio.run(_probe_http_security("127.0.0.1", http_target, {
        "probe_profile": "web", "path": "/",
    }, 8))
    assert outcome.status == "completed"
    findings = outcome.structured["findings"]
    titles = " ".join(f["title"] for f in findings).lower()
    assert "content-security-policy" in titles or "csp" in titles
    assert any(f["category"] == "cookie" for f in findings)
    assert outcome.structured["request_count"] >= 1
    assert outcome.structured["non_destructive"] is True


def test_https_probes_keep_certificate_verification_enabled(monkeypatch):
    from app.services import tool_executor

    contexts = []

    class _Response:
        status = 200
        reason = "OK"

        def read(self, _size):
            return b""

        def getheaders(self):
            return []

    class _Connection:
        sock = None

        def __init__(self, _host, _port, *, timeout, context):
            contexts.append(context)

        def request(self, *_args, **_kwargs):
            return None

        def getresponse(self):
            return _Response()

        def close(self):
            return None

    monkeypatch.setattr(tool_executor.http.client, "HTTPSConnection", _Connection)
    outcome = asyncio.run(tool_executor._probe_http("example.invalid", 443, {}, 5))
    assert outcome.status == "success"
    assert len(contexts) == 1
    assert all(context.check_hostname for context in contexts)
    assert all(context.verify_mode == ssl.CERT_REQUIRED for context in contexts)

    client_options = []

    class _Response:
        status_code = 200
        reason_phrase = "OK"
        headers = tool_executor.httpx.Headers({"Content-Type": "text/plain"})

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def iter_bytes(self):
            yield b"body"
            yield b"x" * (1024 * 1024)

    class _Client:
        def __init__(self, **kwargs):
            client_options.append(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def stream(self, *_args, **_kwargs):
            return _Response()

    monkeypatch.setattr(tool_executor.httpx, "Client", _Client)
    result = tool_executor._http_call("example.invalid", 443, "https", "GET", "/")
    assert result[:2] == (200, [("content-type", "text/plain")])
    assert result[2].startswith(b"body") and len(result[2]) == 1024 * 1024
    assert result[3] == "OK"
    assert client_options == [{
        "verify": True,
        "follow_redirects": False,
        "trust_env": False,
        "timeout": 10,
    }]


def test_behavior_simulation_produces_timeline(http_target):
    outcome = asyncio.run(_simulate_behavior("127.0.0.1", http_target, {
        "actions": ["dns_resolve", "tcp_connect", "http_get", "temp_file"],
    }, 8))
    assert outcome.status == "completed"
    assert outcome.structured["harmless"] is True
    assert outcome.structured["persistence"] is False
    assert len(outcome.structured["timeline"]) == 4
    assert all(item["result"] == "ok" for item in outcome.structured["timeline"])


def test_sample_static_analysis_detects_pe_header(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "storage_root", str(tmp_path))
    samples = tmp_path / "samples"
    samples.mkdir(parents=True)
    sample = samples / "pe_probe.bin"
    # 合成最小 PE 头与一条指示字符串；不是可执行恶意样本
    blob = bytearray(1024)
    blob[0:2] = b"MZ"
    blob[0x3C:0x40] = (0x80).to_bytes(4, "little")
    blob[0x80:0x84] = b"PE\x00\x00"
    blob[0x84:0x8C] = (0x14C).to_bytes(2, "little") + (3).to_bytes(2, "little") + (0).to_bytes(4, "little")
    blob[0x100:0x10A] = b"powershell"
    sample.write_bytes(bytes(blob))
    outcome = _analyze_sample({"sample_path": "pe_probe.bin"})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["executed"] is False and data["network_access"] is False
    assert data["file"]["type"] == "pe"
    assert data["pe"]["sections"] == 3
    assert data["file"]["sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()
    assert any("powershell" in i["detail"].lower() for i in data["indicators"])

    denied = _analyze_sample({"sample_path": str(tmp_path.parent / "outside.txt")})
    assert denied.status == "failed" and denied.error_code == "SAMPLE_PATH_DENIED"


@pytest.mark.skipif(os.name != "nt", reason="持久化审计当前仅支持 Windows")
def test_persistence_audit_read_only_windows():
    from app.services.tool_executor import _persistence_audit

    outcome = _persistence_audit({})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["read_only"] is True
    assert set(data["entry_counts"]) == {"registry_run", "startup_folder", "auto_service", "scheduled_task"}
    assert isinstance(data["entries"], list) and data["entries"]
    assert data["note"].startswith("只读枚举")


@pytest.mark.skipif(os.name != "nt", reason="网络面采集当前依赖 Windows netstat 输出")
def test_network_posture_metadata_only():
    from app.services.tool_executor import _network_posture

    outcome = _network_posture({"host": "127.0.0.1"})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["read_only"] is True
    assert isinstance(data["connection_states"], dict)
    assert data["dns"]["addresses"]
    assert "payload" in data["note"]


def test_credential_hygiene_generates_synthetic_only(tmp_path, monkeypatch):
    from app.services.tool_executor import _credential_hygiene

    monkeypatch.setattr(settings, "storage_root", str(tmp_path))
    (tmp_path / "leaked.env").write_text("DB_PASSWORD=supersecret123\n", encoding="utf-8")
    outcome = _credential_hygiene({"generate": True, "scan_storage": True})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["generated"]["synthetic"] is True
    assert data["generated"]["is_real_credential"] is False
    assert data["real_credentials_accessed"] is False
    assert len(data["generated"]["password"]) == 24
    hits = data["scan"]["hits"]
    assert any(h["file"] == "leaked.env" and h["pattern"] == "generic_password" for h in hits)
    assert all(h["masked"] == "******" for h in hits)


def test_log_integrity_anchor_detects_change():
    from sqlalchemy import select
    from app.core.database import AsyncSessionLocal
    from app.models.core import Organization
    from app.services.tool_executor import _check_log_integrity

    async def _run():
        async with AsyncSessionLocal() as db:
            org_id = (await db.execute(select(Organization.id))).scalar_one()
            first = await _check_log_integrity(db, org_id)
            second = await _check_log_integrity(db, org_id)
            return first, second

    first, second = asyncio.run(_run())
    assert first.structured["verdict"] == "baseline_created"
    assert second.structured["verdict"] in ("match", "extended")
    assert len(second.structured["chain_hash"]) == 64


def test_c2_loopback_simulation_is_harmless():
    from app.services.tool_executor import _c2_simulation

    outcome = _c2_simulation({"heartbeat_count": 3})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["server"].startswith("127.0.0.1:")
    assert data["external_egress"] is False
    assert data["remote_shell"] is False
    assert data["arbitrary_command"] is False
    assert data["persistence"] is False
    assert data["heartbeats"] == 3
    assert len(data["tasks"]) == 3
    assert all(r["status"] == "ok" for r in data["results"])
    assert data["violations"] == []


def test_edr_telemetry_read_only():
    import pytest
    from app.services.tool_executor import _edr_telemetry

    if os.name != "nt":
        pytest.skip("仅 Windows 事件日志")
    outcome = _edr_telemetry({})
    assert outcome.status == "completed"
    data = outcome.structured
    assert data["read_only"] is True and data["config_changes"] is False
    assert isinstance(data["channels"], list) and data["channels"]
    assert set(data["coverage_counts"]) == {"process_create", "network_connection", "file_create",
                                            "registry_change", "powershell_script", "defender_detection"}


def test_c2_and_edr_stage_templates():
    from app.services.agent_service import stages_for

    c2 = stages_for("c2_simulation")
    edr = stages_for("edr_validation")
    assert [s["group_name"] for s in c2] == ["c2_sim", "evidence_collection"]
    assert c2[0]["tool_key"] == "c2_simulation"
    assert [s["group_name"] for s in edr] == ["edr_eval", "evidence_collection"]
    assert edr[0]["tool_key"] == "edr_telemetry"


def test_capability_tools_are_registered(client, auth_headers):
    tools = client.get("/api/v1/tools", headers=auth_headers).json()["data"]
    items = tools["items"] if isinstance(tools, dict) and "items" in tools else tools
    keys = {t["tool_key"] for t in items}
    assert {"http_security_audit", "behavior_simulation", "c2_simulation", "edr_telemetry",
            "sample_static_analysis", "log_integrity_check"} <= keys


def test_seed_scope_covers_controlled_capabilities(client, auth_headers):
    records = client.get("/api/v1/authorization/records", headers=auth_headers).json()["data"]
    local = next(r for r in records if r["asset_id"] == _local_asset(client, auth_headers)["id"])
    assert {"active_validation", "behavior_simulation"} <= set(local["operation_scope"])
