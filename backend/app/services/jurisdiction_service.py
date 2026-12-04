"""国家/地区运行规则模板与模型外发边界检查。

这些 profile 是部署方可编辑的保守默认值，不是法律意见；上线前必须由当地
合规负责人按适用法律、合同与数据驻留要求复核。平台默认禁止源码外发到
非本地模型，只有显式开启且区域规则允许时才可外发。
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, validation_error
from app.models.system import JurisdictionProfile
from app.services import runtime_config

DEFAULT_RULES: Dict[str, Any] = {
    "data_residency_region": "local",
    "external_model_egress": False,
    "source_code_egress": False,
    "allow_confidential_egress": False,
    "audit_retention_days": 365,
    "require_human_approval": True,
    "require_provider_region": True,
    "allowed_model_regions": ["local"],
    "max_target_rps": 5,
    "data_minimization": True,
    "notes": "保守默认值；上线前由当地合规负责人复核，不构成法律意见。",
}

PROFILE_SEEDS = [
    ("generic", "通用保守基线", {}),
    ("eu", "欧盟（EU/EEA）", {"audit_retention_days": 180, "data_minimization": True}),
    ("uk", "英国", {"audit_retention_days": 365, "data_minimization": True}),
    ("us", "美国", {"audit_retention_days": 365}),
    ("ca", "加拿大", {"audit_retention_days": 365, "data_minimization": True}),
    ("de", "德国", {"audit_retention_days": 180, "data_minimization": True}),
    ("fr", "法国", {"audit_retention_days": 180, "data_minimization": True}),
    ("sg", "新加坡", {"audit_retention_days": 365}),
    ("jp", "日本", {"audit_retention_days": 365}),
    ("kr", "韩国", {"audit_retention_days": 365}),
    ("in", "印度", {"audit_retention_days": 365}),
    ("my", "马来西亚", {"audit_retention_days": 365}),
    ("id", "印度尼西亚", {"audit_retention_days": 365}),
    ("ph", "菲律宾", {"audit_retention_days": 365}),
    ("au", "澳大利亚", {"audit_retention_days": 365}),
    ("br", "巴西", {"audit_retention_days": 365}),
    ("za", "南非", {"audit_retention_days": 365}),
    ("ae", "阿联酋", {"audit_retention_days": 365}),
]


def _rules(code: str, overrides: dict) -> dict:
    rules = dict(DEFAULT_RULES)
    rules.update(overrides)
    rules["profile_code"] = code
    return rules


async def ensure_defaults(db: AsyncSession, organization_id: str) -> None:
    existing = (await db.execute(
        select(JurisdictionProfile).where(JurisdictionProfile.organization_id == organization_id)
    )).scalars().all()
    have = {p.code for p in existing}
    now = datetime.now(timezone.utc)
    for code, name, overrides in PROFILE_SEEDS:
        if code in have:
            continue
        db.add(JurisdictionProfile(
            organization_id=organization_id, code=code, name=name,
            rules=_rules(code, overrides), enabled=True, is_default=(code == "generic"),
            created_at=now, updated_at=now,
        ))
    await db.flush()


async def list_profiles(db: AsyncSession, organization_id: str) -> list[JurisdictionProfile]:
    await ensure_defaults(db, organization_id)
    return (await db.execute(
        select(JurisdictionProfile).where(JurisdictionProfile.organization_id == organization_id)
        .order_by(JurisdictionProfile.code)
    )).scalars().all()


async def get_profile(db: AsyncSession, organization_id: str, code: str) -> JurisdictionProfile:
    await ensure_defaults(db, organization_id)
    row = (await db.execute(
        select(JurisdictionProfile).where(JurisdictionProfile.organization_id == organization_id,
                                          JurisdictionProfile.code == code)
    )).scalar_one_or_none()
    if row is None:
        raise not_found(f"区域规则 {code}")
    return row


async def get_active(db: AsyncSession, organization_id: str) -> tuple[JurisdictionProfile, dict]:
    await ensure_defaults(db, organization_id)
    code = str(await runtime_config.get(db, organization_id, "jurisdiction_code",
                                        settings.jurisdiction_code or "generic"))
    row = (await db.execute(
        select(JurisdictionProfile).where(JurisdictionProfile.organization_id == organization_id,
                                          JurisdictionProfile.code == code)
    )).scalar_one_or_none()
    if row is None:
        row = await get_profile(db, organization_id, "generic")
    if not row.enabled:
        raise AppError("JURISDICTION_DISABLED", f"区域规则 {row.code} 已停用", 403)
    rules = dict(DEFAULT_RULES)
    rules.update(row.rules or {})
    return row, rules


async def set_active(db: AsyncSession, organization_id: str, code: str, actor_id: str) -> dict:
    row = await get_profile(db, organization_id, code)
    if not row.enabled:
        raise validation_error(f"区域规则 {code} 已停用，不能设为当前规则")
    await runtime_config.set_value(db, organization_id, "jurisdiction_code", code, actor_id)
    return {"active_code": code, "name": row.name, "rules": row.rules}


async def upsert_profile(db: AsyncSession, organization_id: str, code: str, name: str,
                         rules: Optional[dict], enabled: bool = True) -> JurisdictionProfile:
    code = code.strip().lower()
    if not code or len(code) > 40:
        raise validation_error("区域规则 code 长度必须为 1–40")
    merged = dict(DEFAULT_RULES)
    merged.update(rules or {})
    merged["profile_code"] = code
    row = (await db.execute(
        select(JurisdictionProfile).where(JurisdictionProfile.organization_id == organization_id,
                                          JurisdictionProfile.code == code)
    )).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None:
        row = JurisdictionProfile(organization_id=organization_id, code=code,
                                  name=name[:120] or code, rules=merged, enabled=enabled,
                                  is_default=False, created_at=now, updated_at=now)
        db.add(row)
    else:
        row.name = name[:120] or row.name
        row.rules = merged
        row.enabled = enabled
        row.updated_at = now
    await db.flush()
    return row


def _is_local_provider(provider_type: str) -> bool:
    return (provider_type or "").lower() in ("ollama", "local", "local_ollama")


def check_model_egress(
    rules: dict,
    provider_type: str,
    provider_region: str,
    task_type: str,
    data_classification: str,
    external_source_override: bool = False,
) -> None:
    """在发起任何外部模型 HTTP 请求前调用；本地模型不受外部外发规则限制。"""
    if _is_local_provider(provider_type):
        return
    if not rules.get("external_model_egress", False):
        raise AppError("DATA_EGRESS_DENIED",
                       f"区域规则 {rules.get('profile_code', '')} 禁止外部模型外发；请改用本地模型", 403)
    if task_type == "source_extraction":
        if not settings.allow_external_source_code_egress:
            raise AppError("SOURCE_EGRESS_DENIED",
                           "平台级 ALLOW_EXTERNAL_SOURCE_CODE_EGRESS 未开启；源码禁止外发", 403)
        if not rules.get("source_code_egress", False):
            raise AppError("SOURCE_EGRESS_DENIED",
                           "区域规则禁止源码/代码片段外发到外部模型；请使用本地模型或显式开启源码外发", 403)
    if rules.get("require_provider_region", True):
        if not provider_region:
            raise AppError("DATA_EGRESS_DENIED", "外部模型未标注数据驻留区域，拒绝外发", 403)
        allowed = rules.get("allowed_model_regions") or ["local"]
        if "any" not in allowed and provider_region not in allowed:
            raise AppError("DATA_REGION_MISMATCH",
                           f"模型区域 {provider_region} 不在允许列表 {allowed}", 403)
    if data_classification in ("confidential", "restricted") and not rules.get("allow_confidential_egress", False):
        raise AppError("DATA_EGRESS_DENIED",
                       "高敏数据禁止外发到外部模型；仅本地模型或显式允许的专用网关可处理", 403)
