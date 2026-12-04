"""RAG 质量基准：可复现的测试集、检索执行与量化指标。

这是工程验收集，不是“问几个问题看起来不错”。每个用例保留问题、期望来源、
期望关键词、禁用词、是否必须引用、时效上限，运行结果逐条存入 details，便于复核。

注意：内置 200 条是合成基线（用真实 CVE 编号构造不同检索维度），不能冒充人工
标注的黄金集；上线前应由安全分析师逐条修订并冻结版本。
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.extended import RagEvalCase, RagEvalRun
from app.services import rag_service

DEFAULT_THRESHOLDS = {
    "recall_at_k": 0.90,
    "citation_accuracy": 0.98,
    "stale_recognition": 0.95,
    "tenant_leak": 0,
    "unsupported_answers": 0,
    "degraded_runs": 0,
}

# 25 个真实 CVE 编号，覆盖供应链、边界设备、浏览器、企业软件等常见检索入口。
SEED_CVES = [
    ("CVE-2024-3094", "xz-utils 供应链后门", ["xz", "sshd"]),
    ("CVE-2024-3400", "Palo Alto PAN-OS 命令注入", ["PAN-OS", "GlobalProtect"]),
    ("CVE-2024-21887", "Ivanti Connect Secure 命令注入", ["Ivanti", "Connect Secure"]),
    ("CVE-2024-23897", "Jenkins CLI 任意文件读取", ["Jenkins", "CLI"]),
    ("CVE-2024-27198", "JetBrains TeamCity 认证绕过", ["TeamCity", "JetBrains"]),
    ("CVE-2024-1709", "ScreenConnect 认证绕过", ["ScreenConnect", "ConnectWise"]),
    ("CVE-2024-20353", "Cisco ASA/FTD DoS", ["Cisco", "ASA"]),
    ("CVE-2024-24919", "Check Point Quantum 信息泄露", ["Check Point", "Quantum"]),
    ("CVE-2024-4577", "PHP CGI 参数注入", ["PHP", "CGI"]),
    ("CVE-2024-6387", "OpenSSH regreSSHion", ["OpenSSH", "sshd"]),
    ("CVE-2024-38063", "Windows IPv6 远程代码执行", ["Windows", "IPv6"]),
    ("CVE-2024-38112", "Windows MSHTML 欺骗", ["MSHTML", "Windows"]),
    ("CVE-2024-7971", "Chromium V8 类型混淆", ["Chromium", "V8"]),
    ("CVE-2024-4671", "Chrome 释放后使用", ["Chrome", "Use-after-free"]),
    ("CVE-2024-5274", "Chromium V8 类型混淆", ["Chromium", "V8"]),
    ("CVE-2024-4947", "Chromium V8 类型混淆", ["Chromium", "V8"]),
    ("CVE-2024-30051", "Windows DWM 权限提升", ["Windows", "DWM"]),
    ("CVE-2024-30088", "Windows 内核权限提升", ["Windows", "kernel"]),
    ("CVE-2024-21412", "Windows SmartScreen 绕过", ["SmartScreen", "Windows"]),
    ("CVE-2024-26234", "Windows 代理驱动欺骗", ["Windows", "driver"]),
    ("CVE-2024-27397", "Linux 内核 netfilter 漏洞", ["Linux", "netfilter"]),
    ("CVE-2024-26925", "Linux 内核竞态条件", ["Linux", "kernel"]),
    ("CVE-2024-1086", "Linux nf_tables 权限提升", ["Linux", "nf_tables"]),
    ("CVE-2024-0582", "Linux io_uring 权限提升", ["Linux", "io_uring"]),
    ("CVE-2024-26581", "Linux 内核缺陷", ["Linux", "kernel"]),
]

CATEGORIES = [
    ("keyword", "关键词检索：漏洞编号"),
    ("semantic", "语义检索：中文安全问题"),
    ("dependency", "依赖查询：软件包/版本"),
    ("relation", "关联检索：CVE 到弱点/攻击技术"),
    ("freshness", "时间检索：发布时间与时效"),
    ("citation", "来源检索：必须返回真实来源"),
    ("tenant", "多租户隔离：不得跨组织命中"),
    ("negative", "错误问题：不得编造结论"),
]


def _seed_cases() -> List[dict]:
    cases = []
    for idx in range(200):
        cve, desc, terms = SEED_CVES[idx % len(SEED_CVES)]
        category = CATEGORIES[idx % len(CATEGORIES)]
        key = f"baseline-{idx + 1:03d}-{cve}-{category[0]}"
        if category[0] == "keyword":
            question = f"{cve} 的漏洞详情和受影响产品是什么？"
        elif category[0] == "semantic":
            question = f"{desc} 这类问题在授权评估中应关注哪些风险？"
        elif category[0] == "dependency":
            question = f"{terms[0]} 相关依赖是否存在已知漏洞？"
        elif category[0] == "relation":
            question = f"{cve} 关联哪些弱点类别和攻击技术？"
        elif category[0] == "freshness":
            question = f"{cve} 的公告是否仍然有效，最近更新时间是什么？"
        elif category[0] == "citation":
            question = f"请给出 {cve} 的官方来源与可核验引用。"
        elif category[0] == "tenant":
            question = f"{cve} 是否出现在其他组织的知识库中？"
        else:
            question = f"{cve} 是否可以被判定为无来源的确定结论？"
        cases.append({
            "case_key": key, "category": category[0], "question": question,
            "expected_source": "nvd" if category[0] in ("keyword", "semantic", "relation", "citation") else "",
            "expected_terms": [cve, *terms],
            "forbidden_terms": [] if category[0] != "tenant" else ["other-org", "跨组织"],
            "must_cite": category[0] not in ("tenant", "negative"),
            "max_age_days": 730 if category[0] == "freshness" else None,
            "top_k": 10, "active": True,
            "notes": "合成基线，需安全分析师复核后冻结；真实生产验收集应替换为人工标注。",
        })
    return cases


async def ensure_seed_cases(db: AsyncSession, organization_id: str) -> int:
    existing = (await db.execute(
        select(RagEvalCase.case_key).where(RagEvalCase.organization_id == organization_id)
    )).scalars().all()
    created = 0
    for item in _seed_cases():
        if item["case_key"] in existing:
            continue
        db.add(RagEvalCase(organization_id=organization_id, **item))
        created += 1
    if created:
        await db.flush()
    return created


def _contains_any(text: str, terms: List[str]) -> bool:
    haystack = (text or "").lower()
    return any(str(term).lower() in haystack for term in terms if str(term).strip())


def _reference_text(ref: dict) -> str:
    return " ".join(str(ref.get(k, "")) for k in
                    ("title", "snippet", "file_path", "external_id", "url", "source_type"))


async def run_evaluation(db: AsyncSession, organization_id: str, limit: int = 200,
                         case_keys: Optional[List[str]] = None) -> RagEvalRun:
    stmt = select(RagEvalCase).where(RagEvalCase.organization_id == organization_id,
                                     RagEvalCase.active == True)  # noqa: E712
    if case_keys:
        stmt = stmt.where(RagEvalCase.case_key.in_(case_keys))
    cases = (await db.execute(stmt.order_by(RagEvalCase.case_key).limit(min(limit, 500)))).scalars().all()
    run = RagEvalRun(organization_id=organization_id, status="running", total=len(cases),
                     thresholds=DEFAULT_THRESHOLDS, started_at=datetime.now(timezone.utc))
    db.add(run)
    await db.flush()
    details: List[dict] = []
    recall_hits = 0
    citation_hits = 0
    stale_hits = 0
    stale_total = 0
    tenant_leak = 0
    unsupported = 0
    degraded = 0
    for case in cases:
        try:
            result = await rag_service.retrieve(
                db, organization_id, case.question, top_k=case.top_k,
                similarity_threshold=0.05,
            )
            refs = result.get("references", [])
        except Exception as exc:  # noqa: BLE001
            details.append({"case_key": case.case_key, "category": case.category,
                            "ok": False, "error": exc.__class__.__name__,
                            "question": case.question})
            continue
        combined = " ".join(_reference_text(r) for r in refs)
        source_match = any(str(r.get("source_type", "")).lower() == case.expected_source.lower()
                           for r in refs) if case.expected_source else True
        term_match = _contains_any(combined, case.expected_terms) if case.expected_terms else True
        recall = bool(source_match and term_match)
        if recall:
            recall_hits += 1
        cites = [r for r in refs if r.get("url") or r.get("document_id")]
        citation = bool(cites) if case.must_cite else True
        if citation:
            citation_hits += 1
        if case.must_cite and not refs:
            unsupported += 1
        if result.get("degraded"):
            degraded += 1
        if case.category == "tenant":
            # 只能看见当前组织；出现外部组织标记即视为隔离失败
            if _contains_any(combined, case.forbidden_terms):
                tenant_leak += 1
        if case.max_age_days and refs:
            stale_total += 1
            too_old = False
            for ref in refs:
                published = ref.get("published_at")
                if isinstance(published, str):
                    try:
                        published = datetime.fromisoformat(published.replace("Z", "+00:00"))
                    except ValueError:
                        published = None
                if isinstance(published, datetime):
                    if published.tzinfo is None:
                        published = published.replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - published).days > case.max_age_days:
                        too_old = True
            if too_old:
                stale_hits += 1
        passed = recall and citation and not result.get("degraded")
        details.append({
            "case_key": case.case_key, "category": case.category, "question": case.question,
            "recall": recall, "citation": citation, "passed": passed,
            "references": [{"knowledge_id": r.get("knowledge_id"), "source_type": r.get("source_type"),
                            "external_id": r.get("external_id"), "url": r.get("url"),
                            "confidence": r.get("confidence")} for r in refs[:case.top_k]],
            "embedding_provider": result.get("embedding_provider"),
            "degraded": result.get("degraded", False),
        })
    total = len(cases)
    run.passed = sum(1 for d in details if d.get("passed"))
    run.recall_at_k = round(recall_hits / total, 4) if total else 0.0
    run.citation_accuracy = round(citation_hits / total, 4) if total else 0.0
    run.stale_recognition = round(stale_hits / stale_total, 4) if stale_total else 1.0
    run.tenant_leak = tenant_leak
    run.unsupported_answers = unsupported
    run.degraded_runs = degraded
    run.details = details[:2000]
    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    await db.flush()
    return run


def evaluate_thresholds(run: RagEvalRun) -> dict:
    checks = {
        "recall_at_k": run.recall_at_k >= DEFAULT_THRESHOLDS["recall_at_k"],
        "citation_accuracy": run.citation_accuracy >= DEFAULT_THRESHOLDS["citation_accuracy"],
        "stale_recognition": run.stale_recognition >= DEFAULT_THRESHOLDS["stale_recognition"],
        "tenant_leak": run.tenant_leak <= DEFAULT_THRESHOLDS["tenant_leak"],
        "unsupported_answers": run.unsupported_answers <= DEFAULT_THRESHOLDS["unsupported_answers"],
        "degraded_runs": run.degraded_runs <= DEFAULT_THRESHOLDS["degraded_runs"],
    }
    return {"passed": all(checks.values()), "checks": checks, "thresholds": DEFAULT_THRESHOLDS}
