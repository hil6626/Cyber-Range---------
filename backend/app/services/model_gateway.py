"""模型网关：多供应商路由、超时/限流/熔断与调用日志。

支持 OpenAI 兼容接口与 Ollama；未配置可用模型时抛 MODEL_UNAVAILABLE，
由调用方显式降级（例如源码抽取回退规则引擎），不伪造模型输出。
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import service_unavailable
from app.models.ai import ModelCallLog, ModelConfig, ModelProvider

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


async def _resolve_target(db: AsyncSession, org_id: str, model_type: str):
    result = await db.execute(
        select(ModelConfig, ModelProvider)
        .join(ModelProvider, ModelConfig.provider_id == ModelProvider.id)
        .where(ModelConfig.organization_id == org_id, ModelConfig.enabled == True,  # noqa: E712
               ModelProvider.enabled == True, ModelConfig.model_type == model_type)  # noqa: E712
        .order_by(ModelConfig.created_at)
    )
    return result.first()


async def call_chat(
    db: AsyncSession,
    organization_id: str,
    task_type: str,
    messages: List[dict],
    json_mode: bool = False,
    request_id: str = "",
    timeout: int = 60,
) -> Tuple[str, dict]:
    target = await _resolve_target(db, organization_id, "chat")
    started = time.perf_counter()
    provider_id = None
    model_name = ""

    if target is not None:
        config, provider = target
        provider_id = provider.id
        model_name = config.model_name
        if _breaker_open(provider_id):
            raise service_unavailable("MODEL_CIRCUIT_OPEN", "模型供应商熔断中，已停止自动调用")
        base = (provider.base_url or settings.model_gateway_base_url).rstrip("/")
        if provider.provider_type == "ollama":
            url = f"{base}/api/chat"
            payload = {"model": model_name or settings.ollama_chat_model,
                       "messages": messages, "stream": False,
                       "format": "json" if json_mode else None}
        else:
            url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
            payload = {"model": model_name, "messages": messages, "temperature": 0.1}
            if json_mode:
                payload["response_format"] = {"type": "json_object"}
        headers = {}
        if settings.model_gateway_api_key:
            headers["Authorization"] = f"Bearer {settings.model_gateway_api_key}"
    elif settings.model_gateway_base_url:
        base = settings.model_gateway_base_url.rstrip("/")
        url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
        payload = {"model": settings.model_gateway_model, "messages": messages, "temperature": 0.1}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {settings.model_gateway_api_key}"} if settings.model_gateway_api_key else {}
        model_name = settings.model_gateway_model
        provider_id = "settings-default"
    else:
        raise service_unavailable("MODEL_UNAVAILABLE", "未配置任何可用模型网关；请先登记模型供应商/模型")

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()
        if "choices" in body:
            content = body["choices"][0]["message"]["content"]
            usage = body.get("usage", {})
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
        ))
        return content, {"duration_ms": duration_ms, "model": model_name, "usage": usage}
    except Exception as exc:  # noqa: BLE001
        duration_ms = int((time.perf_counter() - started) * 1000)
        if provider_id:
            _record_failure(provider_id)
        db.add(ModelCallLog(
            organization_id=organization_id, model_id=provider_id, task_type=task_type,
            duration_ms=duration_ms, result="failed", failure_reason=exc.__class__.__name__[:200],
            request_id=request_id,
        ))
        await db.commit()
        raise service_unavailable("MODEL_CALL_FAILED", f"模型调用失败: {exc.__class__.__name__}") from exc


async def call_json(db: AsyncSession, organization_id: str, task_type: str,
                    messages: List[dict], request_id: str = "") -> dict:
    content, meta = await call_chat(db, organization_id, task_type, messages, json_mode=True, request_id=request_id)
    cleaned = content.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0]
    return json.loads(cleaned)


def status() -> dict:
    return {
        "configured": bool(settings.model_gateway_base_url or settings.ollama_base_url),
        "providers_circuit_open": [k for k, (_, until) in _breaker.items()
                                   if until and until > datetime.now(timezone.utc)],
    }
