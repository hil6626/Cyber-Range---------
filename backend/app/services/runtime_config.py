"""运行时开关：数据库覆盖默认配置，取更严格值，支持熔断与在线调整。"""
from __future__ import annotations

import json
from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.audit import SystemConfig

DEFAULTS: Dict[str, Any] = {
    "automation_enabled": settings.automation_enabled,
    "planner_enabled": settings.planner_enabled,
    "auto_retry_enabled": settings.auto_retry_enabled,
    "lateral_move_enabled": False,
    "auto_sample_enabled": settings.auto_sample_enabled,
    "auto_execute_confidence": settings.auto_execute_confidence,
    "manual_review_confidence": settings.manual_review_confidence,
    "max_global_concurrency": settings.max_global_concurrency,
    "max_target_concurrency": settings.max_target_concurrency,
    "max_target_rps": settings.max_target_rps,
    "knowledge_weights": {"github_src": 0.5, "cve": 0.3, "history_case": 0.2},
}

SECRET_WORDS = ("key", "secret", "token", "password", "credential")


def _parse(raw: str, default: Any) -> Any:
    try:
        if isinstance(default, bool):
            return raw.lower() in ("1", "true", "yes", "on")
        if isinstance(default, int):
            return int(raw)
        if isinstance(default, float):
            return float(raw)
        if isinstance(default, (dict, list)):
            return json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return default
    return raw


async def get_all(db: AsyncSession, organization_id: str) -> Dict[str, Any]:
    values = dict(DEFAULTS)
    rows = (await db.execute(
        select(SystemConfig).where(SystemConfig.organization_id == organization_id)
    )).scalars().all()
    for row in rows:
        if row.config_key in values:
            values[row.config_key] = _parse(row.config_value, values[row.config_key])
    # 平台边界：横向移动永远关闭，数据库不能将其打开
    values["lateral_move_enabled"] = False
    return values


async def get(db: AsyncSession, organization_id: str, key: str, default: Any = None) -> Any:
    values = await get_all(db, organization_id)
    return values.get(key, default)


async def set_value(db: AsyncSession, organization_id: str, key: str, value: Any, user_id: str) -> None:
    if key not in DEFAULTS:
        raise ValueError(f"不支持的配置键: {key}")
    if any(word in key for word in SECRET_WORDS):
        raise ValueError("凭据类配置不允许通过系统配置接口写入")
    if key == "lateral_move_enabled" and bool(value):
        raise ValueError("平台边界禁止开启横向移动能力")
    serialized = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    row = (await db.execute(
        select(SystemConfig).where(SystemConfig.organization_id == organization_id,
                                  SystemConfig.config_key == key)
    )).scalar_one_or_none()
    if row is None:
        row = SystemConfig(organization_id=organization_id, config_key=key,
                           config_value=serialized, value_type=type(value).__name__,
                           updated_by=user_id)
        db.add(row)
    else:
        row.config_value = serialized
        row.value_type = type(value).__name__
        row.updated_by = user_id
    await db.commit()
