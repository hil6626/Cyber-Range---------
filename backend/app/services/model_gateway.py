"""模型网关：多供应商路由、区域/数据分类外发边界、超时/熔断与调用日志。

支持 OpenAI 兼容接口与 Ollama；未配置可用模型时抛 MODEL_UNAVAILABLE，
由调用方显式降级（例如源码抽取回退规则引擎），不伪造模型输出。

生产边界：
- 本地 Ollama/本地模型不受外部外发限制；
- 外部模型必须同时满足区域 profile 与 provider 的 egress 开关；
- 源码抽取默认只允许本地模型，外部外发必须由区域规则显式开启；
- provider 凭据从组织级加密保险箱按 credential_ref 解析，不读取全局明文。
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import AppError, service_unavailable
from app.models.ai import ModelCallLog, ModelConfig, ModelProvider
from app.services import jurisdiction_service, runtime_config, secret_service

# 熔断状态：provider_id -> (失败次数, 打开截止时间)
_breaker: Dict[str, Tuple[int, Optional[datetime]]] = {}
_BREAKER_THRESHOLD = 3
_BREAKER_SECONDS = 60


def _breaker_open(provider_id: str) -> bool:
    failures, until = _breaker.get(provider_id, (0, None))
    if until and until > datetime.now(timezone.utc):
        return True
    return False


def _record_failure(provider_id: str) -> None:
    failures, _ = _breaker.get(provider_id, (0, None))
    failures += 1
    until = (datetime.now(timezone.utc) + timedelta(seconds=_BREAKER_SECONDS)
             if failures >= _BREAKER_THRESHOLD else None)
    _breaker[provider_id] = (failures, until)


def _record_success(provider_id: str) -> None:
    _breaker.pop(provider_id, None)


async def _resolve_target(db: AsyncSession, org_id: str, model_type: str,
                          preferred_model_id: Optional[str] = None):
    base_where = (ModelConfig.organization_id == org_id, ModelConfig.enabled == True,  # noqa: E712
                  ModelProvider.enabled == True)  # noqa: E712
    if preferred_model_id:
        result = await db.execute(
            select(ModelConfig, ModelProvider)
            .join(ModelProvider, ModelConfig.provider_id == ModelProvider.id)
            .where(*base_where, ModelConfig.id == preferred_model_id)
        )
        row = result.first()
        if row is not None:
            return row
    result = await db.execute(
        select(ModelConfig, ModelProvider)
        .join(ModelProvider, ModelConfig.provider_id == ModelProvider.id)
        .where(*base_where, ModelConfig.model_type == model_type)
        .order_by(ModelConfig.created_at)
    )
    return result.first()


async def _bound_model_id(db: AsyncSession, org_id: str, task_type: str) -> Optional[str]:
    """读取“任务用途 -> 模型”绑定；读取失败不影响主流程。"""
    if not task_type:
        return None
    try:
        bindings = await runtime_config.get(db, org_id, "task_model_bindings", {}) or {}
        bound = bindings.get(task_type) if isinstance(bindings, dict) else None
        return bound or None
    except Exception:  # noqa: BLE001
        return None


async def _resolve_ollama_default(db: AsyncSession, org_id: str):
    """读取本地模型中心设置的默认 Ollama 模型；未设置返回 None。"""
    try:
        default_name = await runtime_config.get(db, org_id, "ollama_default_model", "") or ""
        if not default_name:
            return None
        result = await db.execute(
            select(ModelConfig, ModelProvider)
            .join(ModelProvider, ModelConfig.provider_id == ModelProvider.id)
            .where(ModelConfig.organization_id == org_id, ModelConfig.enabled == True,  # noqa: E712
                   ModelProvider.enabled == True,  # noqa: E712
                   ModelProvider.provider_type == "ollama",
                   ModelConfig.model_name == default_name)
        )
        return result.first()
    except Exception:  # noqa: BLE001
        return None


async def _provider_credentials(db: AsyncSession, organization_id: str,
                                provider: ModelProvider) -> dict:
    """按 provider.credential_ref 从加密保险箱解析凭据；绝不回发明文。"""
    ref = (getattr(provider, "credential_ref", "") or "").strip()
    if ref:
        token = await secret_service.get_secret(db, organization_id, ref)
        if token is None:
            raise AppError("MODEL_CREDENTIAL_MISSING",
                           f"模型供应商凭据引用 {ref} 不存在或未授权", 503)
        return {"Authorization": f"Bearer {token}"}
    # 仅当 provider 未配置 base_url（沿用全局网关）时才允许全局 key 回退
    if not (provider.base_url or "").strip() and settings.model_gateway_api_key:
        return {"Authorization": f"Bearer {settings.model_gateway_api_key}"}
    return {}


async def _guard_egress(db: AsyncSession, organization_id: str, provider: ModelProvider,
                        task_type: str, data_classification: str) -> None:
    _, rules = await jurisdiction_service.get_active(db, organization_id)
    provider_type = getattr(provider, "provider_type", "") or ""
    if provider_type.lower() in ("ollama", "local", "local_ollama"):
        return
    if not getattr(provider, "egress_allowed", False):
        raise AppError("DATA_EGRESS_DENIED",
                       "该外部模型供应商未开启 egress_allowed，拒绝把请求发出", 403)
    jurisdiction_service.check_model_egress(
        rules,
        provider_type=provider_type,
        provider_region=getattr(provider, "data_residency_region", "") or "",
        task_type=task_type,
        data_classification=data_classification,
        external_source_override=settings.allow_external_source_code_egress,
    )


async def call_chat(
    db: AsyncSession,
    organization_id: str,
    task_type: str,
    messages: List[dict],
    json_mode: bool = False,
    request_id: str = "",
    timeout: int = 60,
    preferred_model_id: Optional[str] = None,
    data_classification: str = "",
    commit_log: bool = False,
) -> Tuple[str, dict]:
    if preferred_model_id:
        target = await _resolve_target(db, organization_id, "chat", preferred_model_id)
        bound_id = preferred_model_id
    else:
        bound_id = await _bound_model_id(db, organization_id, task_type)
        if bound_id:
            target = await _resolve_target(db, organization_id, "chat", bound_id)
        else:
            target = await _resolve_ollama_default(db, organization_id)
            if target is None:
                target = await _resolve_target(db, organization_id, "chat", None)
    bound_fallback = bool(preferred_model_id and (target is None or target[0].id != preferred_model_id)
                          or (not preferred_model_id and bound_id and target is not None
                              and target[0].id != bound_id))
    started = time.perf_counter()
    provider_id = None
    model_name = ""
    classification = data_classification or "internal"
    provider_region = ""

    if target is not None:
        config, provider = target
        provider_id = provider.id
        model_name = config.model_name
        classification = data_classification or getattr(config, "data_classification", "") or "internal"
        provider_region = getattr(provider, "data_residency_region", "") or ""
        await _guard_egress(db, organization_id, provider, task_type, classification)
        if _breaker_open(provider_id):
            raise service_unavailable("MODEL_CIRCUIT_OPEN", "模型供应商熔断中，已停止自动调用")
        base = (provider.base_url or settings.model_gateway_base_url).rstrip("/")
        headers = await _provider_credentials(db, organization_id, provider)
        if provider.provider_type == "ollama":
            url = f"{base}/api/chat"
            payload = {"model": model_name or settings.ollama_chat_model,
                       "messages": messages, "stream": False,
                       "keep_alive": "10m",
                       "options": {"temperature": 0.1, "num_ctx": 4096}}
            if json_mode:
                payload["format"] = "json"
        elif (provider.provider_type or "").lower() == "anthropic":
            token = headers.get("Authorization", "").replace("Bearer ", "", 1)
            headers = {"x-api-key": token, "anthropic-version": "2023-06-01",
                       "content-type": "application/json"}
            system = "\n".join(m["content"] for m in messages if m.get("role") == "system")
            payload = {"model": model_name, "max_tokens": 4096,
                       "messages": [m for m in messages if m.get("role") != "system"]}
            if system:
                payload["system"] = system
            url = f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages"
        else:
            url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
            payload = {"model": model_name, "messages": messages, "temperature": 0.1}
            if json_mode:
                payload["response_format"] = {"type": "json_object"}
    elif settings.model_gateway_base_url and not preferred_model_id:
        base = settings.model_gateway_base_url.rstrip("/")
        # 无 provider 记录的全局网关按外部供应商处理，必须满足区域规则与显式开关
        from app.services import jurisdiction_service as _js
        _, rules = await _js.get_active(db, organization_id)
        _js.check_model_egress(rules, provider_type="openai_compatible",
                               provider_region="external-unregistered",
                               task_type=task_type, data_classification=classification)
        url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
        payload = {"model": settings.model_gateway_model, "messages": messages, "temperature": 0.1}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {settings.model_gateway_api_key}"} if settings.model_gateway_api_key else {}
        model_name = settings.model_gateway_model
        provider_id = "settings-default"
        classification = data_classification or "internal"
    else:
        raise service_unavailable("MODEL_UNAVAILABLE",
                                  "未配置任何可用模型网关；请先登记模型供应商/模型并开启本地模型")

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()
        if "choices" in body:
            content = body["choices"][0]["message"]["content"]
            usage = body.get("usage", {})
        elif "content" in body and isinstance(body["content"], list):  # anthropic
            content = "".join(block.get("text", "") for block in body["content"]
                              if block.get("type") == "text")
            usage = {"prompt_tokens": (body.get("usage") or {}).get("input_tokens", 0),
                     "completion_tokens": (body.get("usage") or {}).get("output_tokens", 0)}
        else:  # ollama
            content = body["message"]["content"]
            usage = {"prompt_tokens": body.get("prompt_eval_count", 0),
                     "completion_tokens": body.get("eval_count", 0)}
        duration_ms = int((time.perf_counter() - started) * 1000)
        if provider_id:
            _record_success(provider_id)
        db.add(ModelCallLog(
            organization_id=organization_id, model_id=provider_id, task_type=task_type,
            input_tokens=usage.get("prompt_tokens", 0), output_tokens=usage.get("completion_tokens", 0),
            duration_ms=duration_ms, result="success", request_id=request_id,
            data_classification=classification,
        ))
        if commit_log:
            await db.commit()
        else:
            await db.flush()
        return content, {"duration_ms": duration_ms, "model": model_name, "usage": usage,
                         "task_type": task_type, "bound_model_id": bound_id,
                         "binding_fallback": bound_fallback,
                         "provider_id": provider_id, "provider_region": provider_region,
                         "data_classification": classification}
    except Exception as exc:  # noqa: BLE001
        duration_ms = int((time.perf_counter() - started) * 1000)
        if provider_id:
            _record_failure(provider_id)
        db.add(ModelCallLog(
            organization_id=organization_id, model_id=provider_id, task_type=task_type,
            duration_ms=duration_ms, result="failed", failure_reason=exc.__class__.__name__[:200],
            request_id=request_id, data_classification=classification,
        ))
        await db.commit()
        if isinstance(exc, AppError):
            raise
        raise service_unavailable("MODEL_CALL_FAILED", f"模型调用失败: {exc.__class__.__name__}") from exc


async def call_json(db: AsyncSession, organization_id: str, task_type: str,
                    messages: List[dict], request_id: str = "",
                    data_classification: str = "") -> dict:
    content, meta = await call_chat(db, organization_id, task_type, messages, json_mode=True,
                                    request_id=request_id, data_classification=data_classification)
    cleaned = content.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0]
    return json.loads(cleaned)


def _canonical(content: str, json_mode: bool) -> str:
    if json_mode:
        try:
            value = json.loads(content)
            return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        except json.JSONDecodeError:
            pass
    return re.sub(r"\s+", " ", content.strip().lower())


async def call_chat_ensemble(
    db: AsyncSession,
    organization_id: str,
    task_type: str,
    messages: List[dict],
    model_ids: Optional[List[str]] = None,
    json_mode: bool = False,
    request_id: str = "",
    require_enabled: bool = True,
) -> Tuple[str, dict]:
    """多模型独立调用 + 结果分组投票；低于阈值返回 needs_review，不静默选一个答案。"""
    config = await runtime_config.get_all(db, organization_id)
    if require_enabled and not config.get("ensemble_enabled", False):
        raise service_unavailable("ENSEMBLE_DISABLED", "多模型协同未启用")
    ids = list(model_ids or [])
    if not ids:
        bindings = config.get("ensemble_bindings") or {}
        raw = bindings.get(task_type) if isinstance(bindings, dict) else None
        ids = list(raw or []) if isinstance(raw, list) else ([raw] if raw else [])
    if len(ids) < 2:
        raise service_unavailable("ENSEMBLE_NOT_CONFIGURED",
                                  "至少需要为任务用途配置 2 个模型才能进行协同投票")
    threshold = float(config.get("ensemble_min_agreement", settings.ensemble_min_agreement))

    async def _one(model_id: str):
        try:
            async with AsyncSessionLocal() as sub_db:
                content, meta = await call_chat(
                    sub_db, organization_id, task_type, messages, json_mode=json_mode,
                    request_id=f"{request_id}:{model_id}", preferred_model_id=model_id,
                    data_classification="internal", commit_log=True,
                )
                return {"model_id": model_id, "ok": True, "content": content, "meta": meta}
        except Exception as exc:  # noqa: BLE001
            return {"model_id": model_id, "ok": False,
                    "error": getattr(exc, "code", exc.__class__.__name__),
                    "detail": getattr(exc, "message", str(exc))[:300]}

    candidates = await asyncio.gather(*[_one(mid) for mid in ids])
    successful = [c for c in candidates if c.get("ok")]
    if not successful:
        raise service_unavailable("ENSEMBLE_ALL_FAILED",
                                  "所有协同模型均调用失败；未生成任何结果")
    groups: Dict[str, List[dict]] = {}
    for item in successful:
        key = _canonical(item["content"], json_mode)
        groups.setdefault(key, []).append(item)
    ranked = sorted(groups.values(), key=lambda g: len(g), reverse=True)
    winner = ranked[0]
    agreement = round(len(winner) / len(successful), 3)
    tie = len(ranked) > 1 and len(ranked[0]) == len(ranked[1])
    status = "agreed" if agreement >= threshold and not tie else "needs_review"
    selected = winner[0]
    return selected["content"], {
        "status": status, "task_type": task_type, "agreement": agreement, "threshold": threshold,
        "tie": tie, "votes": {str(i): len(g) for i, g in enumerate(ranked)},
        "candidate_models": ids, "successful_models": [c["model_id"] for c in successful],
        "candidates": [{"model_id": c["model_id"], "content": c["content"],
                        "meta": c.get("meta", {})} for c in successful],
        "failed": [c for c in candidates if not c.get("ok")],
    }


def status() -> dict:
    return {
        "configured": bool(settings.model_gateway_base_url or settings.ollama_base_url),
        "providers_circuit_open": [k for k, (_, until) in _breaker.items()
                                   if until and until > datetime.now(timezone.utc)],
    }
