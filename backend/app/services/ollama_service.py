"""内嵌 Ollama 本地模型运行时。

职责：
- 探测本机/随包 Ollama 二进制，平台启动时可自动拉起 ``ollama serve``；
- 提供可下载模型目录、真实拉取进度（流式读取 ``/api/pull``）、删除；
- 提供聊天与向量探针，所有结果均来自本机 Ollama，不用规则或模拟输出冒充模型；
- Ollama 未安装/未运行时返回明确的 ``installed/running`` 状态，不伪造在线。

约束：本模块不启动任何外部模型 API，不下载非 Ollama 官方模型，不读取用户私密文件。
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import settings
from app.core.exceptions import resource_conflict, service_unavailable, validation_error

# 允许的模型名：官方 registry 命名，禁止 shell 元字符
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}")

# 可下载目录：全部为 Ollama 官方 registry 模型；大小按官方 manifest 约值，实际以 /api/pull 为准
CATALOG: List[Dict[str, Any]] = [
    {
        "name": "qwen2.5:3b", "label": "Qwen2.5 3B", "type": "chat",
        "size_bytes": 1_900_000_000, "size_label": "约 1.9 GB", "min_ram_gb": 6,
        "languages": ["中文", "英文"], "quantization": "Q4_K_M",
        "description": "预装默认模型：中文理解与安全分析摘要平衡，纯 CPU 可运行。",
        "recommended": True, "preinstalled": True, "context_tokens": 32768,
    },
    {
        "name": "qwen2.5:0.5b", "label": "Qwen2.5 0.5B", "type": "chat",
        "size_bytes": 397_000_000, "size_label": "约 397 MB", "min_ram_gb": 2,
        "languages": ["中文", "英文"], "quantization": "Q4_K_M",
        "description": "极轻量，适合低配设备快速试跑与连通性验证。",
        "recommended": False, "preinstalled": False, "context_tokens": 32768,
    },
    {
        "name": "qwen2.5:1.5b", "label": "Qwen2.5 1.5B", "type": "chat",
        "size_bytes": 986_000_000, "size_label": "约 986 MB", "min_ram_gb": 4,
        "languages": ["中文", "英文"], "quantization": "Q4_K_M",
        "description": "轻量中文模型，适合 8GB 内存笔记本常驻。",
        "recommended": True, "preinstalled": False, "context_tokens": 32768,
    },
    {
        "name": "qwen2.5:7b", "label": "Qwen2.5 7B", "type": "chat",
        "size_bytes": 4_700_000_000, "size_label": "约 4.7 GB", "min_ram_gb": 12,
        "languages": ["中文", "英文"], "quantization": "Q4_K_M",
        "description": "质量更高，但 10GB 内存纯 CPU 推理较慢，建议 16GB 以上。",
        "recommended": False, "preinstalled": False, "context_tokens": 32768,
    },
    {
        "name": "llama3.2:3b", "label": "Llama 3.2 3B", "type": "chat",
        "size_bytes": 2_000_000_000, "size_label": "约 2.0 GB", "min_ram_gb": 6,
        "languages": ["英文"], "quantization": "Q4_K_M",
        "description": "英文安全日志归纳与结构化输出稳定。",
        "recommended": True, "preinstalled": False, "context_tokens": 8192,
    },
    {
        "name": "gemma3:4b", "label": "Gemma 3 4B", "type": "chat",
        "size_bytes": 3_300_000_000, "size_label": "约 3.3 GB", "min_ram_gb": 8,
        "languages": ["英文", "多语言"], "quantization": "Q4_K_M",
        "description": "多语言通用模型，适合报告摘要与知识问答。",
        "recommended": False, "preinstalled": False, "context_tokens": 8192,
    },
    {
        "name": "phi4-mini", "label": "Phi-4 Mini", "type": "chat",
        "size_bytes": 2_500_000_000, "size_label": "约 2.5 GB", "min_ram_gb": 6,
        "languages": ["英文"], "quantization": "Q4_K_M",
        "description": "小体积推理模型，适合英文技术文本分析。",
        "recommended": False, "preinstalled": False, "context_tokens": 16384,
    },
    {
        "name": "nomic-embed-text", "label": "Nomic Embed Text", "type": "embedding",
        "size_bytes": 274_000_000, "size_label": "约 274 MB", "min_ram_gb": 2,
        "languages": ["中文", "英文"], "quantization": "F16",
        "description": "轻量文本向量模型；切换前需重建向量索引，避免维度不兼容。",
        "recommended": True, "preinstalled": False, "context_tokens": 8192,
    },
    {
        "name": "bge-m3", "label": "BGE-M3", "type": "embedding",
        "size_bytes": 1_200_000_000, "size_label": "约 1.2 GB", "min_ram_gb": 4,
        "languages": ["中文", "英文", "多语言"], "quantization": "F16",
        "description": "中文检索效果更好的向量模型；需重建知识库向量。",
        "recommended": False, "preinstalled": False, "context_tokens": 8192,
    },
]

_jobs: Dict[str, Dict[str, Any]] = {}
_tasks: Dict[str, asyncio.Task] = {}
_runtime_process: Optional[subprocess.Popen] = None
_lock = asyncio.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _base() -> str:
    return (settings.ollama_base_url or "http://127.0.0.1:11434").rstrip("/")


def find_binary() -> tuple[Optional[Path], str]:
    """按“显式配置 -> 随包目录 -> PATH -> 用户安装目录”顺序探测。"""
    if settings.ollama_binary:
        path = Path(settings.ollama_binary)
        if path.exists():
            return path, "configured"
    backend_root = Path(__file__).resolve().parents[2]
    candidates = [
        (backend_root / "vendor" / "ollama" / "ollama.exe", "bundled"),
        (backend_root / "vendor" / "ollama" / "ollama", "bundled"),
    ]
    for path, source in candidates:
        if path.exists():
            return path, source
    found = shutil.which("ollama")
    if found:
        return Path(found), "path"
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
    if local.exists():
        return local, "user-install"
    return None, "missing"


def models_dir() -> Path:
    if settings.ollama_models_dir:
        return Path(settings.ollama_models_dir)
    env_dir = os.environ.get("OLLAMA_MODELS")
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".ollama" / "models"


def validate_model_name(model: str) -> str:
    value = (model or "").strip()
    if not _MODEL_RE.fullmatch(value):
        raise validation_error("模型名不合法：仅允许 registry 名称（字母、数字、点、冒号、斜杠、短横线）")
    return value


def canonical_name(model: str) -> str:
    """Ollama 对无 tag 模型返回 ``:latest``；目录比对时归一化。"""
    return model[:-7] if model.endswith(":latest") else model


def catalog() -> List[Dict[str, Any]]:
    return [dict(item) for item in CATALOG]


async def _request(path: str, timeout: float = 3.0, method: str = "GET",
                   payload: Optional[dict] = None) -> Any:
    async with httpx.AsyncClient(timeout=httpx.Timeout(connect=min(timeout, 2.0), read=timeout,
                                                       write=timeout, pool=timeout)) as client:
        resp = await client.request(method, f"{_base()}{path}", json=payload)
        resp.raise_for_status()
        if not resp.content:
            return {}
        return resp.json()


async def status() -> Dict[str, Any]:
    binary, source = find_binary()
    out: Dict[str, Any] = {
        "base_url": _base(), "binary": str(binary) if binary else "",
        "binary_source": source, "installed": binary is not None,
        "running": False, "version": "", "models": [], "models_dir": str(models_dir()),
        "managed": bool(_runtime_process and _runtime_process.poll() is None),
        "error": "",
    }
    try:
        version = await _request("/api/version", timeout=2.0)
        tags = await _request("/api/tags", timeout=4.0)
        out["running"] = True
        out["version"] = str(version.get("version", ""))
        out["models"] = [
            {
                "name": m.get("name", ""),
                "model": m.get("model", m.get("name", "")),
                "base_name": canonical_name(m.get("name", "")),
                "size_bytes": int(m.get("size", 0)),
                "digest": m.get("digest", ""),
                "modified_at": m.get("modified_at", ""),
                "family": (m.get("details") or {}).get("family", ""),
                "parameter_size": (m.get("details") or {}).get("parameter_size", ""),
                "quantization": (m.get("details") or {}).get("quantization_level", ""),
            }
            for m in tags.get("models", [])
        ]
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{exc.__class__.__name__}: Ollama 未响应"
    return out


async def ensure_running(force: bool = False) -> Dict[str, Any]:
    """若服务未运行则拉起本机 Ollama；失败不阻塞平台启动，返回真实状态。"""
    if not force and not settings.ollama_auto_start:
        return await status()
    current = await status()
    if current["running"]:
        return current
    binary, _ = find_binary()
    if binary is None:
        current["error"] = "未找到 ollama 二进制；请先安装 Ollama 或运行 backend/scripts/bootstrap_ollama.ps1"
        return current
    parsed = httpx.URL(_base())
    host = parsed.host or "127.0.0.1"
    port = parsed.port or 11434
    env = os.environ.copy()
    env["OLLAMA_HOST"] = f"{host}:{port}"
    if settings.ollama_models_dir:
        env["OLLAMA_MODELS"] = settings.ollama_models_dir
    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    global _runtime_process
    try:
        _runtime_process = subprocess.Popen(
            [str(binary), "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env, creationflags=creationflags, close_fds=True,
        )
    except Exception as exc:  # noqa: BLE001
        current["error"] = f"启动失败: {exc.__class__.__name__}"
        return current
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        await asyncio.sleep(0.5)
        probe = await status()
        if probe["running"]:
            probe["managed"] = True
            return probe
        if _runtime_process.poll() is not None:
            current["error"] = "Ollama 进程提前退出；端口可能被占用或安装不完整"
            return current
    current["error"] = "Ollama 启动超时（25 秒）"
    return current


def _public_job(job: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in job.items() if not k.startswith("_")}


def list_jobs() -> List[Dict[str, Any]]:
    return [_public_job(j) for j in sorted(_jobs.values(), key=lambda x: x["created_at"], reverse=True)[:30]]


def get_job(model: str) -> Optional[Dict[str, Any]]:
    job = _jobs.get(model)
    return _public_job(job) if job else None


def _active_job() -> Optional[Dict[str, Any]]:
    for job in _jobs.values():
        if job["status"] in ("queued", "running", "cancel_requested"):
            return job
    return None


async def start_pull(model: str) -> Dict[str, Any]:
    model = validate_model_name(model)
    async with _lock:
        active = _active_job()
        if active:
            if active["model"] == model:
                return _public_job(active)
            raise resource_conflict(f"已有模型正在下载：{active['model']}；请等待完成或取消")
        installed = {canonical_name(m["name"]) for m in (await status()).get("models", [])}
        if canonical_name(model) in installed:
            job = {
                "job_id": str(uuid.uuid4()), "model": model, "status": "completed",
                "percent": 100, "completed_bytes": 0, "total_bytes": 0, "phase": "already_installed",
                "error": "", "created_at": _now(), "updated_at": _now(), "finished_at": _now(),
            }
            _jobs[model] = job
            return _public_job(job)
        job: Dict[str, Any] = {
            "job_id": str(uuid.uuid4()), "model": model, "status": "queued", "percent": 0,
            "completed_bytes": 0, "total_bytes": 0, "phase": "queued", "error": "",
            "created_at": _now(), "updated_at": _now(), "finished_at": "",
        }
        _jobs[model] = job
        _tasks[model] = asyncio.create_task(_pull_worker(model))
        return _public_job(job)


async def _pull_worker(model: str) -> None:
    job = _jobs[model]
    job["status"] = "running"
    job["updated_at"] = _now()
    try:
        timeout = httpx.Timeout(connect=10.0, read=None, write=30.0, pool=10.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream("POST", f"{_base()}/api/pull",
                                     json={"name": model, "stream": True}) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if data.get("error"):
                        raise RuntimeError(str(data["error"])[:300])
                    phase = str(data.get("status", ""))
                    completed = int(data.get("completed") or 0)
                    total = int(data.get("total") or 0)
                    if completed or total:
                        job.update({
                            "completed_bytes": completed, "total_bytes": total,
                        })
                    job.update({"phase": phase[:160], "updated_at": _now()})
                    if total > 0:
                        job["percent"] = max(0, min(99, int(completed * 100 / total)))
                    if phase == "success":
                        job["percent"] = 100
        job["status"] = "completed"
        job["percent"] = 100
        job["phase"] = "success"
        job["finished_at"] = _now()
    except asyncio.CancelledError:
        job["status"] = "canceled"
        job["phase"] = "canceled"
        job["finished_at"] = _now()
        raise
    except Exception as exc:  # noqa: BLE001
        job["status"] = "failed"
        job["error"] = f"{exc.__class__.__name__}: {str(exc)[:220]}"
        job["finished_at"] = _now()
    finally:
        job["updated_at"] = _now()
        _tasks.pop(model, None)


async def cancel_pull(model: str) -> Dict[str, Any]:
    job = _jobs.get(model)
    if not job or job["status"] not in ("queued", "running"):
        raise resource_conflict("该模型没有正在执行的下载任务")
    task = _tasks.get(model)
    if task:
        task.cancel()
    return _public_job(job)


async def delete_model(model: str) -> Dict[str, Any]:
    model = validate_model_name(model)
    active = _active_job()
    if active and active["model"] == model:
        raise resource_conflict("模型正在下载，不能删除")
    await _request("/api/delete", timeout=30.0, method="DELETE", payload={"name": model})
    return {"model": model, "deleted": True}


async def probe_chat(model: str, prompt: str) -> Dict[str, Any]:
    model = validate_model_name(model)
    prompt = (prompt or "请用一句话说明当前平台处于授权安全测试模式。").strip()[:2000]
    started = time.perf_counter()
    payload = {
        "model": model, "stream": False, "keep_alive": "10m",
        "messages": [
            {"role": "system", "content": "你是本地安全分析助手。只基于用户给出的信息回答，不编造事实；回答控制在 120 字以内。"},
            {"role": "user", "content": prompt},
        ],
        "options": {"temperature": 0.2, "num_predict": 80, "num_ctx": 2048},
    }
    data = await _request("/api/chat", timeout=settings.ollama_timeout_seconds, method="POST", payload=payload)
    latency_ms = int((time.perf_counter() - started) * 1000)
    content = (data.get("message") or {}).get("content", "")
    eval_count = int(data.get("eval_count") or 0)
    eval_ns = int(data.get("eval_duration") or 0)
    return {
        "model": model, "reply": content, "latency_ms": latency_ms,
        "prompt_tokens": int(data.get("prompt_eval_count") or 0), "output_tokens": eval_count,
        "tokens_per_second": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else 0,
        "total_duration_ms": round(int(data.get("total_duration") or 0) / 1e6, 1),
        "done_reason": data.get("done_reason", ""),
    }


async def probe_embedding(model: str, text: str) -> Dict[str, Any]:
    model = validate_model_name(model)
    text = (text or "授权安全测试平台本地向量探针").strip()[:1000]
    started = time.perf_counter()
    try:
        data = await _request("/api/embed", timeout=settings.ollama_timeout_seconds,
                              method="POST", payload={"model": model, "input": [text]})
        vectors = data.get("embeddings") or []
    except Exception:  # 兼容旧版 /api/embeddings
        data = await _request("/api/embeddings", timeout=settings.ollama_timeout_seconds,
                              method="POST", payload={"model": model, "prompt": text})
        vectors = [data.get("embedding") or []]
    vector = vectors[0] if vectors else []
    norm = (sum(float(v) * float(v) for v in vector) ** 0.5) if vector else 0.0
    return {
        "model": model, "dimension": len(vector), "norm": round(norm, 4),
        "latency_ms": int((time.perf_counter() - started) * 1000), "sample": [round(float(v), 4) for v in vector[:5]],
    }


async def runtime_summary() -> Dict[str, Any]:
    st = await status()
    return {
        "policy": "local_only",
        "base_url": st["base_url"], "installed": st["installed"], "running": st["running"],
        "version": st["version"], "binary_source": st["binary_source"],
        "models_dir": st["models_dir"], "managed": st["managed"],
        "models_count": len(st["models"]), "catalog_count": len(CATALOG),
    }
