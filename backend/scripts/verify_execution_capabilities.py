"""真实执行能力端到端验证（仅本地回环目标）。

前置：后端 127.0.0.1:18081、演示目标 127.0.0.1:18080 已启动。
本脚本会：
1. 登录并定位“本机演示服务”授权记录；
2. 若缺少 active_validation/behavior_simulation scope，则通过正式 API 扩范围（版本 +1）；
3. 通过只读工具端点执行 Web 安全/认证检查、样本静态分析、日志完整性校验；
4. 创建 CONTROLLED 行为模拟规划 → 审批 → 启动 → 等执行完成；
5. 输出每一步的真实响应摘要，任一失败即非零退出。
"""
import json
import sys
import time
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:18081"
USER = {"username": "admin", "password": "Admin@123456"}
CONTROLLED_SCOPES = {"active_validation", "behavior_simulation"}


def call(client, method, path, **kwargs):
    resp = client.request(method, f"{BASE}{path}", **kwargs)
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text[:300]}
    if resp.status_code >= 400:
        raise SystemExit(f"{method} {path} -> {resp.status_code}: {json.dumps(body, ensure_ascii=False)}")
    return body.get("data", body)


def main() -> int:
    evidence = {}
    with httpx.Client(timeout=180) as client:
        login = call(client, "POST", "/api/v1/auth/login", json=USER)
        headers = {"Authorization": f"Bearer {login['access_token']}"}
        client.headers.update(headers)

        assets = call(client, "GET", "/api/v1/assets")["items"]
        local = next(a for a in assets if a["name"] == "本机演示服务")
        asset_id, host, port = local["id"], local.get("ip_address") or local["hostname"], 18080
        evidence["asset"] = {"id": asset_id, "host": host, "port": port}

        records = call(client, "GET", "/api/v1/authorization/records")
        record = next(r for r in records if r["asset_id"] == asset_id and r["status"] == "active")
        scope = set(record["operation_scope"])
        if not CONTROLLED_SCOPES <= scope:
            record = call(client, "PUT", f"/api/v1/authorization/records/{record['id']}/scope",
                          json={"operation_scope": sorted(scope | CONTROLLED_SCOPES)})
        evidence["authorization"] = {"version": record["authorization_version"],
                                     "scope": record["operation_scope"]}

        # 让执行器可以真实运行（本地开发实例）
        call(client, "PUT", "/api/v1/system/config", json={"automation_enabled": True})

        target = {"asset_id": asset_id, "host": host, "port": port, "protocol": "http"}
        web = call(client, "POST", "/api/v1/tools/http_security_audit/run", json={
            "target": target, "task_type": "web_security_check",
            "params": {"probe_profile": "web", "path": "/", "rate_limit": 5,
                       "non_destructive": True, "timeout": 30},
        })
        evidence["web_security_audit"] = {
            "status": web["status"], "findings": len(web["structured_result"]["findings"]),
            "severity": web["structured_result"]["severity_counts"],
            "requests": web["structured_result"]["request_count"],
            "titles": [f["title"] for f in web["structured_result"]["findings"]][:6],
        }

        samples_dir = Path("storage/samples").resolve()
        samples_dir.mkdir(parents=True, exist_ok=True)
        sample = samples_dir / "lab_static_probe.bin"
        blob = bytearray(512)
        blob[0:2] = b"MZ"
        blob[0x3C:0x40] = (0x80).to_bytes(4, "little")
        blob[0x80:0x84] = b"PE\x00\x00"
        blob[0x84:0x8C] = (0x14C).to_bytes(2, "little") + (2).to_bytes(2, "little") + (0).to_bytes(4, "little")
        blob[0x100:0x108] = b"powershell"
        sample.write_bytes(bytes(blob))
        sample_hit = call(client, "POST", "/api/v1/tools/sample_static_analysis/run", json={
            "target": target, "task_type": "sample_static_analysis",
            "params": {"sample_path": "lab_static_probe.bin", "rate_limit": 5},
        })
        evidence["sample_static"] = {"status": sample_hit["status"],
                                     "file": sample_hit["structured_result"]["file"],
                                     "pe": sample_hit["structured_result"]["pe"],
                                     "executed": sample_hit["structured_result"]["executed"]}

        integrity = call(client, "POST", "/api/v1/tools/log_integrity_check/run", json={
            "target": target, "task_type": "log_integrity_check",
            "params": {"rate_limit": 5},
        })
        evidence["log_integrity"] = {"status": integrity["status"],
                                     "verdict": integrity["structured_result"]["verdict"],
                                     "records": integrity["structured_result"]["record_count"],
                                     "hash": integrity["structured_result"]["chain_hash"][:16]}

        persistence = call(client, "POST", "/api/v1/tools/persistence_audit/run", json={
            "target": target, "task_type": "persistence_audit", "params": {"rate_limit": 5},
        })
        evidence["persistence_audit"] = {"status": persistence["status"],
                                         "read_only": persistence["structured_result"]["read_only"],
                                         "counts": persistence["structured_result"]["entry_counts"],
                                         "findings": len(persistence["structured_result"]["findings"])}

        posture = call(client, "POST", "/api/v1/tools/network_posture/run", json={
            "target": target, "task_type": "network_posture", "params": {"rate_limit": 5},
        })
        evidence["network_posture"] = {"status": posture["status"],
                                       "states": posture["structured_result"]["connection_states"],
                                       "listening": posture["structured_result"]["unique_listening_ports"]}

        cred = call(client, "POST", "/api/v1/tools/credential_hygiene/run", json={
            "target": target, "task_type": "credential_hygiene",
            "params": {"generate": True, "scan_storage": True, "rate_limit": 5},
        })
        evidence["credential_hygiene"] = {
            "status": cred["status"],
            "synthetic": cred["structured_result"]["generated"]["synthetic"],
            "real_accessed": cred["structured_result"]["real_credentials_accessed"],
            "policy_keys": sorted(cred["structured_result"]["password_policy"]),
            "secret_hits": len(cred["structured_result"]["scan"]["hits"]),
        }

        segment = call(client, "POST", "/api/v1/tools/network_segment_check/run", json={
            "target": target, "task_type": "network_segment_check",
            "params": {"max_ports": 2, "rate_limit": 5, "non_destructive": True},
        })
        evidence["segment_check"] = {
            "status": segment["status"],
            "matrix": segment["structured_result"]["matrix"][:4],
            "gaps": len(segment["structured_result"]["gaps"]),
        }

        nuclei = call(client, "POST", "/api/v1/tools/nuclei/run", json={
            "target": target, "task_type": "vuln_assessment",
            "params": {"rate_limit": 5, "timeout": 120},
        })
        evidence["nuclei"] = {"status": nuclei["status"],
                              "matches": len(nuclei["structured_result"]["matches"])}

        c2 = call(client, "POST", "/api/v1/tools/c2_simulation/run", json={
            "target": target, "task_type": "c2_simulation",
            "params": {"heartbeat_count": 3, "rate_limit": 5, "non_destructive": True},
        })
        evidence["c2_simulation"] = {
            "status": c2["status"],
            "server": c2["structured_result"]["server"],
            "heartbeats": c2["structured_result"]["heartbeats"],
            "tasks": len(c2["structured_result"]["tasks"]),
            "requests": c2["structured_result"]["requests"],
            "external_egress": c2["structured_result"]["external_egress"],
            "remote_shell": c2["structured_result"]["remote_shell"],
        }

        edr = call(client, "POST", "/api/v1/tools/edr_telemetry/run", json={
            "target": target, "task_type": "edr_validation", "params": {"rate_limit": 5},
        })
        evidence["edr_telemetry"] = {
            "status": edr["status"],
            "covered": edr["structured_result"]["covered"],
            "gaps": edr["structured_result"]["gaps"],
            "channels": [{"channel": c["channel"], "enabled": c["enabled"],
                          "recent_24h": c["recent_24h"]} for c in edr["structured_result"]["channels"]],
        }

        plan = call(client, "POST", "/api/v1/agents/plans", json={
            "name": "E2E 无害行为模拟", "objective": "验证行为模拟遥测与检测证据",
            "asset_ids": [asset_id], "task_type": "behavior_simulation",
            "authorization_version": record["authorization_version"],
            "constraints": {"rate_limit": 5, "non_destructive": True, "lab_isolation": True},
        })
        plan_id = plan["plan_id"]
        plan_detail = call(client, "GET", f"/api/v1/agents/plans/{plan_id}")
        call(client, "POST", f"/api/v1/agents/plans/{plan_id}/approve",
             json={"expected_version": plan_detail["version"], "comment": "E2E 受控审批"})
        call(client, "POST", f"/api/v1/agents/plans/{plan_id}/start")
        final = {}
        for _ in range(60):
            final = call(client, "GET", f"/api/v1/agents/plans/{plan_id}/queue")
            if final["status"] in ("completed", "failed", "terminated", "cancelled"):
                break
            time.sleep(2)
        evidence["behavior_plan"] = {
            "plan_id": plan_id, "status": final.get("status"),
            "groups": [{"name": g["group_name"], "tasks": len(g["tasks"])} for g in final.get("queue_groups", [])],
            "summary": final.get("summary"),
        }
        tasks = [t for g in final.get("queue_groups", []) for t in g["tasks"]]
        behavior_task = next((t for t in tasks if t["tool_ref"].get("tool_key") == "behavior_simulation"), None)
        evidence["behavior_plan"]["behavior_task"] = behavior_task and {
            "state": behavior_task["state"], "result": behavior_task["result_summary"],
            "timeline": ((behavior_task["feedback"].get("structured_result") or {}).get("timeline") or [])[:4],
        }

    print(json.dumps(evidence, ensure_ascii=False, indent=2))
    ok = (evidence["web_security_audit"]["status"] in ("completed", "success")
          and evidence["sample_static"]["status"] in ("completed", "success")
          and evidence["persistence_audit"]["status"] in ("completed", "success")
          and evidence["network_posture"]["status"] in ("completed", "success")
          and evidence["credential_hygiene"]["status"] in ("completed", "success")
          and evidence["segment_check"]["status"] in ("completed", "success")
          and evidence["nuclei"]["status"] in ("completed", "success")
          and evidence["c2_simulation"]["status"] in ("completed", "success")
          and evidence["edr_telemetry"]["status"] in ("completed", "success")
          and evidence["behavior_plan"]["status"] == "completed"
          and evidence["behavior_plan"]["behavior_task"]["state"] == "completed")
    print(f"EXECUTION_CAPABILITY_CHECK={'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
