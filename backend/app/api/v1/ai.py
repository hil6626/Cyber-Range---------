"""AI 管控 API：模型供应商/模型路由/调用统计、Agent 能力开关、经验库。"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.dependencies import get_current_principal
from app.core.exceptions import not_found, resource_conflict, service_unavailable, validation_error
from app.core.permissions import require_permission
from app.core.responses import ok
from app.integrations import adapters
from app.models.ai import (
    AgentExperience,
    KnowledgeDocument,
    ModelCallLog,
    ModelConfig,
    ModelProvider,
    RegisteredTool,
)
from app.models.blue import RiskRecord
from app.models.red import AgentPlan
from app.services import audit_service, model_gateway, ollama_service, runtime_config

router = APIRouter(prefix="/ai", tags=["AI 管控"])

# 允许绑定的任务用途：仅分析/生成类，不含任何主动攻击执行用途
TASK_PURPOSES = {
    "source_extraction": "源码能力抽取",
    "vuln_reasoning": "漏洞推理",
    "sample_analysis": "样本静态分析",
    "defense_plan": "防御方案生成",
    "report_summary": "报告摘要",
}


class ProviderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    provider_type: str = "openai_compatible"
    base_url: str = ""
    credential_ref: str = ""
    data_residency_region: str = ""
    egress_allowed: bool = False
    enabled: bool = True
    timeout_seconds: int = 60


class ModelCreate(BaseModel):
    provider_id: str = Field(min_length=1, max_length=36)
    model_name: str = Field(min_length=1, max_length=120)
    model_type: str = "chat"
    max_context_tokens: int = Field(default=32768, ge=512, le=1_000_000)
    enabled: bool = True
    data_classification: str = Field(default="internal",
                                     pattern="^(public|internal|confidential|restricted)$")


class EnsembleRequest(BaseModel):
    task_type: str = Field(default="vuln_reasoning", max_length=60)
    messages: list[dict] = Field(min_length=1, max_length=20)
    model_ids: list[str] = Field(default_factory=list, max_length=8)
    json_mode: bool = False
    request_id: str = ""


class EnsembleConfigRequest(BaseModel):
    ensemble_enabled: bool = False
    ensemble_bindings: dict = Field(default_factory=dict)
    ensemble_min_agreement: float = Field(default=0.66, ge=0.1, le=1.0)


class OllamaPullRequest(BaseModel):
    model: str = Field(min_length=1, max_length=120)


class OllamaProbeRequest(BaseModel):
    model: str = Field(min_length=1, max_length=120)
    mode: str = "chat"
    prompt: str = Field(default="", max_length=2000)


class OllamaDefaultRequest(BaseModel):
    model: str = Field(min_length=1, max_length=120)
    model_type: str = "chat"
    bind_tasks: bool = True


async def _ollama_provider(db: AsyncSession, organization_id: str) -> ModelProvider:
    provider = (await db.execute(
        select(ModelProvider).where(ModelProvider.organization_id == organization_id,
                                    ModelProvider.provider_type == "ollama")
    )).scalars().first()
    if provider is None:
        provider = ModelProvider(
            organization_id=organization_id, name="本地 Ollama（内嵌）", provider_type="ollama",
            base_url=settings.ollama_base_url, credential_ref="", enabled=True, timeout_seconds=180,
            data_residency_region="local", egress_allowed=True,
        )
        db.add(provider)
        await db.flush()
    return provider


@router.get("/dashboard")
async def dashboard(principal: dict = Depends(require_permission("ai.dashboard.read")),
                    db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    providers = await db.scalar(select(func.count()).select_from(ModelProvider)
                                .where(ModelProvider.organization_id == org))
    models = await db.scalar(select(func.count()).select_from(ModelConfig)
                             .where(ModelConfig.organization_id == org))
    docs = await db.scalar(select(func.count()).select_from(KnowledgeDocument)
                           .where(KnowledgeDocument.organization_id == org))
    approved = await db.scalar(select(func.count()).select_from(KnowledgeDocument)
                               .where(KnowledgeDocument.organization_id == org,
                                      KnowledgeDocument.review_status == "approved"))
    calls = await db.scalar(select(func.count()).select_from(ModelCallLog)
                            .where(ModelCallLog.organization_id == org))
    plans = await db.scalar(select(func.count()).select_from(AgentPlan)
                            .where(AgentPlan.organization_id == org))
    risks = await db.scalar(select(func.count()).select_from(RiskRecord)
                            .where(RiskRecord.organization_id == org))
    return ok({"providers": providers or 0, "models": models or 0,
               "documents": docs or 0, "documents_approved": approved or 0,
               "model_calls": calls or 0, "plans": plans or 0, "risks": risks or 0,
               "gateway": model_gateway.status(), "integration": adapters.model_gateway_status().__dict__})


@router.get("/ensemble/config")
async def get_ensemble_config(principal: dict = Depends(require_permission("ai.dashboard.read")),
                              db: AsyncSession = Depends(get_db)):
    values = await runtime_config.get_all(db, principal["organization_id"])
    return ok({"ensemble_enabled": values.get("ensemble_enabled", False),
               "ensemble_bindings": values.get("ensemble_bindings", {}),
               "ensemble_min_agreement": values.get("ensemble_min_agreement", 0.66),
               "task_purposes": TASK_PURPOSES,
               "note": "投票低于阈值返回 needs_review，不会静默选择一个答案"})


@router.put("/ensemble/config")
async def set_ensemble_config(payload: EnsembleConfigRequest,
                              principal: dict = Depends(require_permission("ai.models.manage")),
                              db: AsyncSession = Depends(get_db)):
    await runtime_config.set_value(db, principal["organization_id"], "ensemble_enabled",
                                   payload.ensemble_enabled, principal["user_id"])
    await runtime_config.set_value(db, principal["organization_id"], "ensemble_bindings",
                                   payload.ensemble_bindings, principal["user_id"])
    await runtime_config.set_value(db, principal["organization_id"], "ensemble_min_agreement",
                                   payload.ensemble_min_agreement, principal["user_id"])
    return ok({"ensemble_enabled": payload.ensemble_enabled,
               "ensemble_bindings": payload.ensemble_bindings,
               "ensemble_min_agreement": payload.ensemble_min_agreement},
              message="多模型协同配置已更新")


@router.post("/ensemble")
async def run_ensemble(payload: EnsembleRequest,
                       principal: dict = Depends(require_permission("ai.models.manage")),
                       db: AsyncSession = Depends(get_db)):
    content, meta = await model_gateway.call_chat_ensemble(
        db, principal["organization_id"], payload.task_type, payload.messages,
        model_ids=payload.model_ids, json_mode=payload.json_mode,
        request_id=payload.request_id, require_enabled=False,
    )
    return ok({"content": content, "meta": meta}, code="OK",
              message="多模型投票完成；status=needs_review 时不得直接自动执行")


@router.get("/providers")
async def providers(principal: dict = Depends(require_permission("ai.dashboard.read")),
                    db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(ModelProvider).where(ModelProvider.organization_id == principal["organization_id"])
        .order_by(ModelProvider.created_at)
    )).scalars().all()
    return ok([{"provider_id": p.id, "name": p.name, "provider_type": p.provider_type,
                "base_url": p.base_url, "credential_ref": p.credential_ref,
                "data_residency_region": p.data_residency_region,
                "egress_allowed": p.egress_allowed,
                "enabled": p.enabled, "timeout_seconds": p.timeout_seconds}
               for p in rows])


@router.post("/providers", status_code=201)
async def create_provider(payload: ProviderCreate,
                          principal: dict = Depends(require_permission("ai.models.manage")),
                          db: AsyncSession = Depends(get_db)):
    provider = ModelProvider(organization_id=principal["organization_id"], **payload.model_dump())
    db.add(provider)
    await db.commit()
    await db.refresh(provider)
    return ok({"provider_id": provider.id}, code="CREATED")


@router.put("/providers/{provider_id}")
async def update_provider(provider_id: str, payload: dict,
                          principal: dict = Depends(require_permission("ai.models.manage")),
                          db: AsyncSession = Depends(get_db)):
    provider = (await db.execute(
        select(ModelProvider).where(ModelProvider.id == provider_id,
                                    ModelProvider.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if provider is None:
        raise not_found("模型供应商")
    for key in ("name", "provider_type", "base_url", "credential_ref", "enabled",
                "timeout_seconds", "data_residency_region", "egress_allowed"):
        if key in payload:
            setattr(provider, key, payload[key])
    await db.commit()
    return ok({"provider_id": provider.id, "enabled": provider.enabled}, message="供应商已更新")


@router.get("/models")
async def models(principal: dict = Depends(require_permission("ai.dashboard.read")),
                 db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(ModelConfig).where(ModelConfig.organization_id == principal["organization_id"])
        .order_by(ModelConfig.created_at)
    )).scalars().all()
    return ok([{"model_id": m.id, "provider_id": m.provider_id, "model_name": m.model_name,
                "model_type": m.model_type, "max_context_tokens": m.max_context_tokens,
                "enabled": m.enabled, "data_classification": m.data_classification}
               for m in rows])


@router.post("/models", status_code=201)
async def create_model(payload: ModelCreate,
                       principal: dict = Depends(require_permission("ai.models.manage")),
                       db: AsyncSession = Depends(get_db)):
    provider = (await db.execute(
        select(ModelProvider).where(ModelProvider.id == payload.provider_id,
                                    ModelProvider.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if provider is None:
        raise not_found("模型供应商")
    model = ModelConfig(organization_id=principal["organization_id"], **payload.model_dump())
    db.add(model)
    await db.commit()
    await db.refresh(model)
    return ok({"model_id": model.id}, code="CREATED")


@router.put("/models/{model_id}")
async def update_model(model_id: str, payload: dict,
                       principal: dict = Depends(require_permission("ai.models.manage")),
                       db: AsyncSession = Depends(get_db)):
    model = (await db.execute(
        select(ModelConfig).where(ModelConfig.id == model_id,
                                  ModelConfig.organization_id == principal["organization_id"])
    )).scalar_one_or_none()
    if model is None:
        raise not_found("模型")
    for key in ("model_name", "model_type", "max_context_tokens", "enabled", "data_classification"):
        if key in payload:
            setattr(model, key, payload[key])
    await db.commit()
    return ok({"model_id": model.id, "enabled": model.enabled}, message="模型已更新")


@router.get("/routing")
async def routing(principal: dict = Depends(require_permission("ai.dashboard.read")),
                  db: AsyncSession = Depends(get_db)):
    values = await runtime_config.get_all(db, principal["organization_id"])
    providers = (await db.execute(
        select(ModelProvider).where(ModelProvider.organization_id == principal["organization_id"],
                                    ModelProvider.enabled == True)  # noqa: E712
    )).scalars().all()
    models = (await db.execute(
        select(ModelConfig).where(ModelConfig.organization_id == principal["organization_id"],
                                  ModelConfig.enabled == True)  # noqa: E712
    )).scalars().all()
    return ok({"weights": values["knowledge_weights"],
               "auto_execute_confidence": values["auto_execute_confidence"],
               "manual_review_confidence": values["manual_review_confidence"],
               "task_bindings": values["task_model_bindings"],
               "ensemble_enabled": values.get("ensemble_enabled", False),
               "ensemble_bindings": values.get("ensemble_bindings", {}),
               "ensemble_min_agreement": values.get("ensemble_min_agreement", 0.66),
               "task_purposes": TASK_PURPOSES,
               "providers": [{"provider_id": p.id, "name": p.name, "type": p.provider_type}
                             for p in providers],
               "models": [{"model_id": m.id, "model_name": m.model_name, "type": m.model_type}
                          for m in models],
               "circuit": model_gateway.status()})


@router.put("/routing")
async def update_routing(payload: dict,
                         principal: dict = Depends(require_permission("ai.agent.configure")),
                         db: AsyncSession = Depends(get_db)):
    updated = {}
    if "knowledge_weights" in payload:
        weights = payload["knowledge_weights"]
        for key in ("github_src", "cve", "history_case"):
            if key in weights:
                value = float(weights[key])
                if value < 0 or value > 1:
                    raise ValueError("权重必须在 0~1")
        await runtime_config.set_value(db, principal["organization_id"], "knowledge_weights",
                                       weights, principal["user_id"])
        updated["knowledge_weights"] = weights
    for key in ("auto_execute_confidence", "manual_review_confidence"):
        if key in payload:
            value = float(payload[key])
            if not 0 <= value <= 1:
                raise ValueError("置信度阈值必须在 0~1")
            await runtime_config.set_value(db, principal["organization_id"], key, value,
                                           principal["user_id"])
            updated[key] = value
    if "task_model_bindings" in payload:
        bindings = payload["task_model_bindings"]
        if not isinstance(bindings, dict):
            raise validation_error("task_model_bindings 必须是 任务用途->模型ID 的对象")
        model_ids = set((await db.execute(
            select(ModelConfig.id).where(ModelConfig.organization_id == principal["organization_id"],
                                         ModelConfig.enabled == True)  # noqa: E712
        )).scalars().all())
        cleaned = {}
        for purpose, model_id in bindings.items():
            if purpose not in TASK_PURPOSES:
                raise validation_error(f"未知任务用途: {purpose}")
            if model_id in (None, "", "default"):
                continue
            if model_id not in model_ids:
                raise validation_error(f"模型不存在或已停用: {model_id}")
            cleaned[purpose] = model_id
        await runtime_config.set_value(db, principal["organization_id"], "task_model_bindings",
                                       cleaned, principal["user_id"])
        updated["task_model_bindings"] = cleaned
    return ok({"updated": updated}, message="检索、置信度与任务模型绑定已更新")


@router.get("/model-calls/statistics")
async def call_statistics(principal: dict = Depends(require_permission("ai.dashboard.read")),
                          db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    total = await db.scalar(select(func.count()).select_from(ModelCallLog)
                            .where(ModelCallLog.organization_id == org)) or 0
    success = await db.scalar(select(func.count()).select_from(ModelCallLog)
                              .where(ModelCallLog.organization_id == org,
                                     ModelCallLog.result == "success")) or 0
    failed = await db.scalar(select(func.count()).select_from(ModelCallLog)
                             .where(ModelCallLog.organization_id == org,
                                    ModelCallLog.result == "failed")) or 0
    avg = await db.scalar(select(func.avg(ModelCallLog.duration_ms))
                          .where(ModelCallLog.organization_id == org)) or 0
    recent = (await db.execute(
        select(ModelCallLog).where(ModelCallLog.organization_id == org)
        .order_by(ModelCallLog.created_at.desc()).limit(50)
    )).scalars().all()
    return ok({"total_calls": total, "success": success, "failed": failed,
               "avg_duration_ms": round(float(avg), 1),
               "recent": [{"model_id": r.model_id, "task_type": r.task_type,
                           "result": r.result, "duration_ms": r.duration_ms,
                           "input_tokens": r.input_tokens, "output_tokens": r.output_tokens,
                           "failure_reason": r.failure_reason, "created_at": r.created_at}
                          for r in recent]})


@router.get("/agent/capability")
async def capability(principal: dict = Depends(require_permission("ai.dashboard.read")),
                     db: AsyncSession = Depends(get_db)):
    values = await runtime_config.get_all(db, principal["organization_id"])
    tools = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == principal["organization_id"])
    )).scalars().all()
    return ok({**values, "tools": [{"tool_key": t.tool_key, "name": t.name,
                                    "enabled": t.enabled} for t in tools],
               "boundary": {"lateral_move": "disabled_by_platform",
                            "exploit_execution": "not_supported",
                            "auto_execute": "requires_approved_plan"}})


@router.put("/agent/capability")
async def update_capability(payload: dict,
                            principal: dict = Depends(require_permission("ai.agent.configure")),
                            db: AsyncSession = Depends(get_db)):
    updated = {}
    for key, value in payload.items():
        await runtime_config.set_value(db, principal["organization_id"], key, value, principal["user_id"])
        updated[key] = value
    return ok({"updated": updated}, message="Agent 能力配置已更新")


@router.get("/experiences")
async def list_experiences(principal: dict = Depends(require_permission("ai.knowledge.read")),
                           db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(AgentExperience).where(AgentExperience.organization_id == principal["organization_id"])
        .order_by(AgentExperience.created_at.desc()).limit(200)
    )).scalars().all()
    return ok([{"experience_id": e.id, "title": e.title, "content": e.content,
                "review_status": e.review_status, "source_plan_id": e.source_plan_id,
                "created_at": e.created_at} for e in rows])


@router.get("/ollama/status")
async def ollama_status(principal: dict = Depends(require_permission("ai.dashboard.read")),
                        db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    runtime = await ollama_service.status()
    provider = (await db.execute(
        select(ModelProvider).where(ModelProvider.organization_id == org,
                                    ModelProvider.provider_type == "ollama")
    )).scalars().first()
    configs = []
    if provider:
        configs = (await db.execute(
            select(ModelConfig).where(ModelConfig.organization_id == org,
                                      ModelConfig.provider_id == provider.id,
                                      ModelConfig.enabled == True)  # noqa: E712
        )).scalars().all()
    registered_ids = {c.model_name: c.id for c in configs}
    installed = {ollama_service.canonical_name(m["name"]): m for m in runtime.get("models", [])}
    catalog = []
    for item in ollama_service.catalog():
        row = dict(item)
        meta = installed.get(ollama_service.canonical_name(item["name"]))
        row["installed"] = meta is not None
        row["registered"] = item["name"] in registered_ids
        row["model_id"] = registered_ids.get(item["name"])
        if meta:
            row["actual_size_bytes"] = meta["size_bytes"]
            row["parameter_size"] = meta["parameter_size"]
        catalog.append(row)
    values = await runtime_config.get_all(db, org)
    return ok({
        **runtime, "provider_id": provider.id if provider else "",
        "provider_enabled": provider.enabled if provider else False,
        "registered_models": [{"model_id": c.id, "model_name": c.model_name,
                               "model_type": c.model_type, "enabled": c.enabled}
                              for c in configs],
        "catalog": catalog, "default_model": values.get("ollama_default_model", ""),
        "task_bindings": values.get("task_model_bindings", {}),
        "jobs": ollama_service.list_jobs(),
    })


@router.post("/ollama/start")
async def ollama_start(principal: dict = Depends(require_permission("ai.models.manage")),
                       db: AsyncSession = Depends(get_db)):
    result = await ollama_service.ensure_running(force=True)
    await audit_service.record(
        db, principal["organization_id"], principal["user_id"], "ollama.runtime.start",
        resource_type="ollama_runtime", result="success" if result.get("running") else "failed",
        detail={"running": result.get("running"), "version": result.get("version"),
                "error": result.get("error", "")},
    )
    await db.commit()
    return ok(result, message="本地 Ollama 已运行" if result.get("running") else "本地 Ollama 启动失败")


@router.post("/ollama/pull")
async def ollama_pull(payload: OllamaPullRequest,
                      principal: dict = Depends(require_permission("ai.models.manage")),
                      db: AsyncSession = Depends(get_db)):
    job = await ollama_service.start_pull(payload.model)
    await audit_service.record(
        db, principal["organization_id"], principal["user_id"], "ollama.model.pull",
        resource_type="ollama_model", resource_id=job["model"], result="success",
        detail={"status": job["status"], "job_id": job["job_id"]},
    )
    await db.commit()
    return ok(job, code="ACCEPTED", message="模型下载任务已启动")


@router.get("/ollama/jobs")
async def ollama_jobs(principal: dict = Depends(require_permission("ai.dashboard.read"))):
    return ok(ollama_service.list_jobs())


@router.post("/ollama/cancel")
async def ollama_cancel(payload: OllamaPullRequest,
                        principal: dict = Depends(require_permission("ai.models.manage")),
                        db: AsyncSession = Depends(get_db)):
    job = await ollama_service.cancel_pull(payload.model)
    await audit_service.record(
        db, principal["organization_id"], principal["user_id"], "ollama.model.cancel",
        resource_type="ollama_model", resource_id=payload.model, result="success",
    )
    await db.commit()
    return ok(job, message="已请求取消下载")


@router.post("/ollama/delete")
async def ollama_delete(payload: OllamaPullRequest,
                        principal: dict = Depends(require_permission("ai.models.manage")),
                        db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    provider = await _ollama_provider(db, org)
    configs = (await db.execute(
        select(ModelConfig).where(ModelConfig.organization_id == org,
                                  ModelConfig.provider_id == provider.id,
                                  ModelConfig.model_name == payload.model)
    )).scalars().all()
    bindings = await runtime_config.get(db, org, "task_model_bindings", {}) or {}
    if any(c.id in set(bindings.values()) for c in configs):
        raise resource_conflict("模型仍绑定分析任务，请先在模型路由中解除绑定")
    await ollama_service.delete_model(payload.model)
    for config in configs:
        config.enabled = False
    if (await runtime_config.get(db, org, "ollama_default_model", "")) == payload.model:
        await runtime_config.set_value(db, org, "ollama_default_model", "", principal["user_id"])
    await audit_service.record(
        db, org, principal["user_id"], "ollama.model.delete", resource_type="ollama_model",
        resource_id=payload.model, result="success",
    )
    await db.commit()
    return ok({"model": payload.model, "deleted": True}, message="模型已从本机删除")


@router.post("/ollama/probe")
async def ollama_probe(payload: OllamaProbeRequest,
                       principal: dict = Depends(require_permission("ai.models.manage")),
                       db: AsyncSession = Depends(get_db)):
    try:
        if payload.mode == "embedding":
            result = await ollama_service.probe_embedding(payload.model, payload.prompt)
        elif payload.mode == "chat":
            result = await ollama_service.probe_chat(payload.model, payload.prompt)
        else:
            raise validation_error("mode 仅支持 chat / embedding")
    except Exception as exc:  # noqa: BLE001
        if hasattr(exc, "code"):
            raise
        raise service_unavailable("OLLAMA_PROBE_FAILED", f"本地模型调用失败: {exc.__class__.__name__}") from exc
    await audit_service.record(
        db, principal["organization_id"], principal["user_id"], "ollama.model.probe",
        resource_type="ollama_model", resource_id=payload.model, result="success",
        detail={"mode": payload.mode, "latency_ms": result.get("latency_ms", 0)},
    )
    await db.commit()
    return ok(result)


@router.post("/ollama/default")
async def ollama_default(payload: OllamaDefaultRequest,
                         principal: dict = Depends(require_permission("ai.models.manage")),
                         db: AsyncSession = Depends(get_db)):
    org = principal["organization_id"]
    runtime = await ollama_service.status()
    installed = {ollama_service.canonical_name(m["name"]) for m in runtime.get("models", [])}
    if ollama_service.canonical_name(payload.model) not in installed:
        raise validation_error("模型尚未下载，不能设为默认")
    if payload.model_type != "chat":
        raise validation_error("仅 chat 模型可设为分析默认模型")
    provider = await _ollama_provider(db, org)
    provider.enabled = True
    config = (await db.execute(
        select(ModelConfig).where(ModelConfig.organization_id == org,
                                  ModelConfig.provider_id == provider.id,
                                  ModelConfig.model_name == payload.model)
    )).scalars().first()
    if config is None:
        config = ModelConfig(
            organization_id=org, provider_id=provider.id, model_name=payload.model,
            model_type="chat", max_context_tokens=32768, enabled=True,
            data_classification="internal",
        )
        db.add(config)
        await db.flush()
    config.enabled = True
    config.model_type = "chat"
    await runtime_config.set_value(db, org, "ollama_default_model", payload.model, principal["user_id"])
    if payload.bind_tasks:
        bindings = await runtime_config.get(db, org, "task_model_bindings", {}) or {}
        bindings = dict(bindings)
        for purpose in TASK_PURPOSES:
            bindings[purpose] = config.id
        await runtime_config.set_value(db, org, "task_model_bindings", bindings, principal["user_id"])
    await audit_service.record(
        db, org, principal["user_id"], "ollama.model.default", resource_type="ollama_model",
        resource_id=payload.model, result="success",
        detail={"model_id": config.id, "bind_tasks": payload.bind_tasks},
    )
    await db.commit()
    return ok({"model": payload.model, "model_id": config.id, "bind_tasks": payload.bind_tasks},
              message="已设为本地默认分析模型" if payload.bind_tasks else "已记录默认模型")


@router.post("/experiences", status_code=201)
async def create_experience(payload: dict,
                            principal: dict = Depends(require_permission("ai.knowledge.review")),
                            db: AsyncSession = Depends(get_db)):
    exp = AgentExperience(
        organization_id=principal["organization_id"], title=payload.get("title", "未命名经验")[:200],
        content=payload.get("content", ""), review_status="approved",
        created_by=principal["user_id"],
    )
    db.add(exp)
    await db.commit()
    await db.refresh(exp)
    return ok({"experience_id": exp.id}, code="CREATED", message="经验已入正式库")

