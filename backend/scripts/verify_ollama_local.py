"""本地 Ollama 模型端到端验收（真实下载/推理/平台路由）。

前置：后端 18081、Vite 可选；本机 Ollama 已由平台探测或可自动拉起。
运行：backend\\.venv\\Scripts\\python.exe backend\\scripts\\verify_ollama_local.py
输出：frontend/artifacts/ollama-local-verification.json 与终端 PASS/FAIL 摘要。
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

BACKEND_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_ROOT.parent
ARTIFACT = PROJECT_ROOT / "frontend" / "artifacts" / "ollama-local-verification.json"
BASE = os.environ.get("API_BASE", "http://127.0.0.1:18081/api/v1")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@123456")
CHAT_MODEL = os.environ.get("OLLAMA_CHAT_MODEL", "qwen2.5:3b")
EMBED_MODEL = os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text")

results: list[dict] = []


def check(name: str, condition: bool, detail) -> None:
    results.append({
        "name": name, "status": "PASS" if condition else "FAIL",
        "detail": detail, "at": datetime.now(timezone.utc).isoformat(),
    })
    print(f"[{'PASS' if condition else 'FAIL'}] {name}: {detail}")


def login(client: httpx.Client) -> tuple[dict, str]:
    resp = client.post(f"{BASE}/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASSWORD})
    resp.raise_for_status()
    data = resp.json()["data"]
    return data, data["access_token"]


async def gateway_probe(org_id: str) -> dict:
    """走平台 model_gateway 的真实路由与数据库调用日志，而不是直达 Ollama。"""
    sys.path.insert(0, str(BACKEND_ROOT))
    os.chdir(BACKEND_ROOT)  # 让 Settings 的相对 SQLite 路径指向 backend/security_platform.db
    from app.core.database import AsyncSessionLocal
    from app.services import model_gateway

    async with AsyncSessionLocal() as db:
        content, meta = await model_gateway.call_chat(
            db, org_id, "report_summary",
            [{"role": "user", "content": "用一句话总结：本地模型只用于授权安全测试。"}],
            request_id="ollama-e2e", timeout=180,
        )
        await db.commit()
    return {"content": content, "meta": meta}


def main() -> int:
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    client = httpx.Client(timeout=240.0, follow_redirects=True)
    summary: dict = {"started_at": datetime.now(timezone.utc).isoformat(), "base": BASE}
    try:
        data, token = login(client)
        org_id = data["user"]["organization_id"]
        headers = {"Authorization": f"Bearer {token}"}
        summary["organization_id"] = org_id

        status = client.get(f"{BASE}/ai/ollama/status", headers=headers).json()["data"]
        summary["runtime"] = status
        check("Ollama 已安装", bool(status.get("installed")), status.get("binary"))
        check("Ollama 运行中", bool(status.get("running")), f"version={status.get('version')}")
        installed = {m.get("base_name") or m["name"].removesuffix(":latest") for m in status.get("models", [])}
        check("预装模型 qwen2.5:3b 已安装", CHAT_MODEL in installed, sorted(installed))
        check("模型目录可下载项 >= 8", len(status.get("catalog", [])) >= 8, len(status.get("catalog", [])))

        default = client.post(f"{BASE}/ai/ollama/default", headers=headers,
                              json={"model": CHAT_MODEL, "model_type": "chat", "bind_tasks": True})
        check("设置默认模型成功", default.status_code == 200, default.text[:200])
        config_id = default.json()["data"]["model_id"]
        routing = client.get(f"{BASE}/ai/routing", headers=headers).json()["data"]
        check("5 类分析任务已绑定本地模型",
              set(routing.get("task_bindings", {}).values()) == {config_id},
              routing.get("task_bindings", {}))

        chat = client.post(f"{BASE}/ai/ollama/probe", headers=headers,
                           json={"model": CHAT_MODEL, "mode": "chat",
                                 "prompt": "用一句话说明授权安全测试的边界，不超过40字。"})
        check("Chat 探针 HTTP 200", chat.status_code == 200, chat.text[:200])
        chat_data = chat.json()["data"]
        summary["chat"] = chat_data
        check("Chat 返回非空真实文本", bool(chat_data.get("reply")), chat_data.get("reply", "")[:120])
        check("Chat 输出 token > 0", int(chat_data.get("output_tokens") or 0) > 0, chat_data.get("output_tokens"))

        if EMBED_MODEL not in installed:
            pull = client.post(f"{BASE}/ai/ollama/pull", headers=headers, json={"model": EMBED_MODEL})
            check("下载任务创建", pull.status_code == 200, pull.text[:200])
            job = None
            for _ in range(80):
                time.sleep(3)
                jobs = client.get(f"{BASE}/ai/ollama/jobs", headers=headers).json()["data"]
                job = next((j for j in jobs if j["model"] == EMBED_MODEL), None)
                if job and job["status"] in ("completed", "failed", "canceled"):
                    break
            check("可选模型真实下载完成", bool(job and job["status"] == "completed"), job)
            summary["pull_job"] = job
        else:
            check("可选模型已存在（跳过重复下载）", True, EMBED_MODEL)

        embed = client.post(f"{BASE}/ai/ollama/probe", headers=headers,
                            json={"model": EMBED_MODEL, "mode": "embedding", "prompt": "授权安全测试"})
        check("Embedding 探针 HTTP 200", embed.status_code == 200, embed.text[:200])
        embed_data = embed.json()["data"]
        summary["embedding"] = embed_data
        check("Embedding 维度 > 0", int(embed_data.get("dimension") or 0) > 0, embed_data.get("dimension"))

        gateway = asyncio.run(gateway_probe(org_id))
        summary["gateway"] = gateway
        check("平台 model_gateway 路由到本地模型", bool(gateway["content"]), gateway["content"][:160])
        check("model_gateway 元数据包含耗时", int(gateway["meta"].get("duration_ms", 0)) > 0,
              gateway["meta"])

        final = client.get(f"{BASE}/ai/ollama/status", headers=headers).json()["data"]
        summary["final_models"] = [m["name"] for m in final.get("models", [])]
        check("最终模型数 >= 3", len(final.get("models", [])) >= 3, summary["final_models"])
    except Exception as exc:  # noqa: BLE001
        check("端到端脚本无异常", False, f"{exc.__class__.__name__}: {exc}")
        summary["error"] = f"{exc.__class__.__name__}: {str(exc)[:300]}"
    finally:
        client.close()

    summary["finished_at"] = datetime.now(timezone.utc).isoformat()
    summary["checks"] = results
    summary["status"] = "PASS" if all(r["status"] == "PASS" for r in results) else "FAIL"
    ARTIFACT.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"RESULT={summary['status']}")
    print(f"ARTIFACT={ARTIFACT}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
