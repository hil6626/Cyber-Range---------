"""AI 多模型分析工作流：Single / Multi-Model / Consensus / Review。

关键约束：
- 每个模型使用相同输入 Schema，但独立调用、独立保存，不允许后一个模型看到前一个结论；
- 统一要求 JSON 输出并保留 citations；引用必须由调用方/检索上下文提供，不由模型凭空生成；
- 低一致率/平票/模型失败显式标记 needs_review，不把“投票数”当成正确性；
- 所有结果与耗时/Token/失败原因留痕，供后续质量评估。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import AppError, service_unavailable, validation_error
from app.models.ai import ModelConfig, ModelProvider
from app.models.extended import AIAnalysisResult, AIAnalysisRun
from app.services import model_gateway, rag_service, runtime_config

OUTPUT_SCHEMA = {
    "summary": "string",
    "findings": [{"title": "string", "severity": "string", "evidence": "string"}],
    "citations": [{"url": "string", "title": "string"}],
    "confidence": "number 0-1",
    "needs_review": "boolean",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_output(content: str) -> dict:
    cleaned = content.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0]
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"summary": cleaned[:4000], "findings": [], "citations": [], "confidence": 0.0,
            "needs_review": True, "format_error": "输出不是合法 JSON"}


def _canonical(output: dict) -> str:
    return json.dumps(output, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


async def _resolve_model_ids(db: AsyncSession, organization_id: str, task_type: str,
                              explicit: Optional[List[str]]) -> List[str]:
    if explicit:
        return explicit
    config = await runtime_config.get_all(db, organization_id)
    bindings = config.get("ensemble_bindings") or {}
    values = bindings.get(task_type) if isinstance(bindings, dict) else None
    if isinstance(values, list):
        return [str(v) for v in values]
    if isinstance(values, str) and values:
        return [values]
    rows = (await db.execute(
        select(ModelConfig.id).join(ModelProvider, ModelConfig.provider_id == ModelProvider.id)
        .where(ModelConfig.organization_id == organization_id,
               ModelConfig.enabled == True, ModelProvider.enabled == True,  # noqa: E712
               ModelConfig.model_type == "chat")
        .order_by(ModelConfig.created_at).limit(4)
    )).scalars().all()
    return list(rows)


async def _one_model(organization_id: str, model_id: str, task_type: str, messages: List[dict],
                     request_id: str, json_mode: bool) -> dict:
    started = time.perf_counter()
    try:
        async with AsyncSessionLocal() as sub_db:
            content, meta = await model_gateway.call_chat(
                sub_db, organization_id, task_type, messages, json_mode=json_mode,
                request_id=f"{request_id}:{model_id}", preferred_model_id=model_id,
                data_classification="internal", commit_log=True,
            )
        return {"model_id": model_id, "status": "success", "content": content,
                "parsed": _parse_output(content), "meta": meta,
                "duration_ms": int((time.perf_counter() - started) * 1000)}
    except Exception as exc:  # noqa: BLE001
        return {"model_id": model_id, "status": "failed", "content": "",
                "parsed": {}, "meta": {},
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "error": str(getattr(exc, "message", exc))[:1000]}


def _messages(question: str, context: str, citations: List[dict]) -> List[dict]:
    system = (
        "你是授权安全测试平台的安全分析员。只依据提供的上下文回答；"
        "不得编造 CVE、URL、软件版本或利用结果。无法确认时必须写 needs_review=true。"
        "输出必须是 JSON，字段为 summary、findings、citations、confidence、needs_review；"
        "citations 只能引用输入上下文中出现的 URL 或知识条目，不能自造。"
    )
    user = json.dumps({"question": question, "context": context, "allowed_citations": citations},
                      ensure_ascii=False)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


async def run_analysis(db: AsyncSession, principal: dict, question: str, mode: str = "single",
                       task_type: str = "security_analysis", model_ids: Optional[List[str]] = None,
                       context: str = "", citations: Optional[List[dict]] = None) -> dict:
    if not question.strip():
        raise validation_error("分析问题不能为空")
    if mode not in ("single", "multi", "consensus", "review"):
        raise validation_error("分析模式必须是 single/multi/consensus/review")
    citations = citations or []
    # 未显式提供上下文时，自动走已审核知识/RAG；不让模型脱离证据回答。
    if not context.strip():
        retrieved = await rag_service.retrieve(db, principal["organization_id"], question, top_k=10)
        refs = retrieved.get("references", []) or []
        if refs:
            context = "\n\n".join(
                f"[{r.get('external_id') or r.get('file_path') or r.get('knowledge_id')}] "
                f"{r.get('snippet', '')}\nURL: {r.get('url', '')}"
                for r in refs
            )[:12000]
            if not citations:
                citations = [{"title": r.get("external_id") or r.get("file_path") or "knowledge",
                              "url": r.get("url", ""), "source_type": r.get("source_type", ""),
                              "confidence": r.get("confidence", 0)} for r in refs]
    ids = await _resolve_model_ids(db, principal["organization_id"], task_type, model_ids)
    if not ids:
        raise service_unavailable("MODEL_UNAVAILABLE", "没有可用 chat 模型；请先登记模型并启用")
    if mode in ("multi", "consensus", "review") and len(ids) < 2:
        raise service_unavailable("ENSEMBLE_NOT_CONFIGURED", "该模式至少需要 2 个模型")
    run = AIAnalysisRun(
        organization_id=principal["organization_id"], mode=mode, task_type=task_type,
        status="running", input_hash=hashlib.sha256(question.encode()).hexdigest(),
        question=question[:4000], citations=citations, created_by=principal["user_id"],
        started_at=_now(),
    )
    db.add(run)
    await db.flush()
    messages = _messages(question, context[:12000], citations)
    results: List[dict] = []
    if mode == "consensus":
        try:
            content, meta = await model_gateway.call_chat_ensemble(
                db, principal["organization_id"], task_type, messages, model_ids=ids,
                json_mode=True, request_id=run.id, require_enabled=True,
            )
            parsed = _parse_output(content)
            run.consensus_score = float(meta.get("agreement", 0.0))
            run.needs_review = meta.get("status") != "agreed" or bool(parsed.get("needs_review"))
            for candidate in meta.get("candidates", []) or []:
                results.append({"model_id": candidate.get("model_id"), "status": "success",
                                "content": candidate.get("content", ""),
                                "parsed": _parse_output(candidate.get("content", "")),
                                "meta": candidate.get("meta", {})})
            for failure in meta.get("failed", []) or []:
                results.append({"model_id": failure.get("model_id"), "status": "failed",
                                "error": failure.get("detail", failure.get("error", ""))})
            run.summary = parsed.get("summary", "")
        except Exception as exc:  # noqa: BLE001
            run.status = "failed"
            run.error = str(getattr(exc, "message", exc))[:2000]
            run.finished_at = _now()
            await db.flush()
            if isinstance(exc, AppError):
                raise
            raise service_unavailable("AI_ANALYSIS_FAILED", run.error) from exc
    else:
        candidates = await asyncio.gather(*[
            _one_model(principal["organization_id"], mid, task_type, messages, run.id, True)
            for mid in ids
        ])
        results = list(candidates)
        successful = [c for c in candidates if c.get("status") == "success"]
        if not successful:
            run.status = "failed"
            run.error = "所有模型均调用失败"
            run.finished_at = _now()
            await db.flush()
            raise service_unavailable("AI_ANALYSIS_ALL_FAILED", run.error)
        if mode == "single":
            selected = successful[0]
            run.summary = selected["parsed"].get("summary", "")
            run.consensus_score = 1.0 if len(successful) == 1 else 0.0
            run.needs_review = bool(selected["parsed"].get("needs_review"))
        elif mode == "review":
            primary = successful[0]
            secondary = successful[1] if len(successful) > 1 else None
            run.summary = primary["parsed"].get("summary", "")
            if secondary:
                same = _canonical(primary["parsed"]) == _canonical(secondary["parsed"])
                run.consensus_score = 1.0 if same else 0.0
                run.needs_review = not same or bool(primary["parsed"].get("needs_review"))
            else:
                run.consensus_score = 0.0
                run.needs_review = True
        else:  # multi
            groups: Dict[str, int] = {}
            for item in successful:
                groups[_canonical(item["parsed"])] = groups.get(_canonical(item["parsed"]), 0) + 1
            run.consensus_score = round(max(groups.values()) / len(successful), 3) if groups else 0.0
            run.needs_review = run.consensus_score < float(
                (await runtime_config.get(db, principal["organization_id"],
                                          "ensemble_min_agreement", settings.ensemble_min_agreement))
            ) or any(item["parsed"].get("needs_review") for item in successful)

    for item in results:
        result = AIAnalysisResult(
            organization_id=principal["organization_id"], run_id=run.id,
            model_id=str(item.get("model_id", "")), status=item.get("status", "failed"),
            output={"content": item.get("content", "")},
            normalized=item.get("parsed", {}), confidence=float(item.get("parsed", {}).get("confidence", 0.0) or 0.0),
            duration_ms=int(item.get("meta", {}).get("duration_ms", item.get("duration_ms", 0)) or 0),
            input_tokens=int((item.get("meta", {}).get("usage") or {}).get("prompt_tokens", 0) or 0),
            output_tokens=int((item.get("meta", {}).get("usage") or {}).get("completion_tokens", 0) or 0),
            error=item.get("error", ""), created_at=_now(),
        )
        db.add(result)
    run.results = results[:10]
    run.status = "completed"
    run.finished_at = _now()
    await db.flush()
    return {
        "run_id": run.id, "mode": mode, "status": run.status,
        "consensus_score": run.consensus_score, "needs_review": run.needs_review,
        "summary": run.summary, "citations": citations,
        "models": [{"model_id": item.get("model_id"), "status": item.get("status"),
                    "error": item.get("error", ""),
                    "summary": (item.get("parsed") or {}).get("summary", "")[:500]} for item in results],
        "quality": {
            "model_count": len(ids), "successful": len([r for r in results if r.get("status") == "success"]),
            "failed": len([r for r in results if r.get("status") == "failed"]),
            "duration_ms": sum(int(r.get("meta", {}).get("duration_ms", 0) or 0) for r in results),
            "input_tokens": sum(int((r.get("meta", {}).get("usage") or {}).get("prompt_tokens", 0) or 0)
                                for r in results),
            "output_tokens": sum(int((r.get("meta", {}).get("usage") or {}).get("completion_tokens", 0) or 0)
                                 for r in results),
        },
    }


async def quality_summary(db: AsyncSession, organization_id: str) -> dict:
    runs = (await db.execute(
        select(AIAnalysisRun).where(AIAnalysisRun.organization_id == organization_id,
                                    AIAnalysisRun.status == "completed")
        .order_by(AIAnalysisRun.started_at.desc()).limit(200)
    )).scalars().all()
    results = (await db.execute(
        select(AIAnalysisResult).where(AIAnalysisResult.organization_id == organization_id)
        .order_by(AIAnalysisResult.created_at.desc()).limit(1000)
    )).scalars().all()
    total = len(runs)
    if not total:
        return {"measured": False, "reason": "尚无完成的 AI 分析运行"}
    review = sum(1 for r in runs if r.needs_review)
    avg_agreement = round(sum(float(r.consensus_score or 0) for r in runs) / total, 3)
    citation_coverage = round(sum(1 for r in runs if r.citations) / total, 3)
    avg_latency = round(sum(int(x.duration_ms or 0) for x in results) / len(results), 1) if results else 0
    token_cost = sum(int(x.input_tokens or 0) + int(x.output_tokens or 0) for x in results)
    return {
        "measured": True, "runs": total, "needs_review": review,
        "review_rate": round(review / total, 3), "model_agreement": avg_agreement,
        "citation_coverage": citation_coverage,
        "avg_latency_ms": avg_latency, "token_total": token_cost,
        "hallucination_rate": None, "classification_accuracy": None,
        "note": "幻觉率/分类准确率需要人工标注的黄金集，未标注前不伪造指标；引用覆盖率是当前可计算代理指标。",
    }
