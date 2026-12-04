"""工具与依赖供应链治理。

记录每个第三方工具的官方地址、版本、SHA-256、许可证、依赖、支持系统、所需权限、
安装/更新状态与风险等级；支持离线校验下载文件哈希。扫描本身由 CI 的 Syft/Grype/
Trivy/Semgrep/CodeQL 执行，平台只记录结果与状态，不伪造“已扫描/已安全”。
"""
from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import not_found, validation_error
from app.models.extended import SupplyChainComponent


BUILTIN_COMPONENTS = [
    {"component_key": "nuclei", "name": "Nuclei", "component_type": "tool", "vendor": "ProjectDiscovery",
     "homepage": "https://projectdiscovery.io/nuclei", "repository_url": "https://github.com/projectdiscovery/nuclei",
     "license": "MIT", "supported_os": ["linux", "windows", "darwin"], "risk_level": "medium"},
    {"component_key": "ffuf", "name": "ffuf", "component_type": "tool", "vendor": "ffuf",
     "homepage": "https://ffuf.io/", "repository_url": "https://github.com/ffuf/ffuf",
     "license": "Apache-2.0", "supported_os": ["linux", "windows", "darwin"], "risk_level": "medium"},
    {"component_key": "postgresql", "name": "PostgreSQL", "component_type": "service", "vendor": "PostgreSQL",
     "homepage": "https://www.postgresql.org/", "license": "PostgreSQL License",
     "supported_os": ["linux"], "risk_level": "high"},
    {"component_key": "qdrant", "name": "Qdrant", "component_type": "service", "vendor": "Qdrant",
     "homepage": "https://qdrant.tech/", "repository_url": "https://github.com/qdrant/qdrant",
     "license": "Apache-2.0", "supported_os": ["linux"], "risk_level": "medium"},
    {"component_key": "minio", "name": "MinIO", "component_type": "service", "vendor": "MinIO",
     "homepage": "https://min.io/", "repository_url": "https://github.com/minio/minio",
     "license": "AGPL-3.0", "supported_os": ["linux"], "risk_level": "high"},
    {"component_key": "redis", "name": "Redis", "component_type": "service", "vendor": "Redis",
     "homepage": "https://redis.io/", "repository_url": "https://github.com/redis/redis",
     "license": "RSALv2/SSPLv1", "supported_os": ["linux"], "risk_level": "medium"},
    {"component_key": "ollama", "name": "Ollama", "component_type": "tool", "vendor": "Ollama",
     "homepage": "https://ollama.com/", "repository_url": "https://github.com/ollama/ollama",
     "license": "MIT", "supported_os": ["linux", "windows", "darwin"], "risk_level": "medium"},
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def ensure_defaults(db: AsyncSession, organization_id: str) -> int:
    existing = (await db.execute(
        select(SupplyChainComponent.component_key)
        .where(SupplyChainComponent.organization_id == organization_id)
    )).scalars().all()
    created = 0
    for item in BUILTIN_COMPONENTS:
        if item["component_key"] in existing:
            continue
        db.add(SupplyChainComponent(
            organization_id=organization_id, **item,
            install_status="unknown", update_status="unknown",
            required_privileges=["container-runtime"] if item["component_type"] == "service" else [],
        ))
        created += 1
    if created:
        await db.flush()
    return created


async def list_components(db: AsyncSession, organization_id: str) -> List[SupplyChainComponent]:
    return (await db.execute(
        select(SupplyChainComponent).where(SupplyChainComponent.organization_id == organization_id)
        .order_by(SupplyChainComponent.component_type, SupplyChainComponent.name)
    )).scalars().all()


async def get_component(db: AsyncSession, organization_id: str, component_id: str) -> SupplyChainComponent:
    row = (await db.execute(
        select(SupplyChainComponent).where(SupplyChainComponent.id == component_id,
                                          SupplyChainComponent.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise not_found("供应链组件")
    return row


def component_dict(row: SupplyChainComponent) -> dict:
    return {"id": row.id, "component_key": row.component_key, "name": row.name,
            "component_type": row.component_type, "vendor": row.vendor, "version": row.version,
            "latest_version": row.latest_version, "homepage": row.homepage,
            "download_url": row.download_url, "repository_url": row.repository_url,
            "sha256": row.sha256, "license": row.license, "dependencies": row.dependencies,
            "supported_os": row.supported_os, "required_privileges": row.required_privileges,
            "risk_level": row.risk_level, "install_status": row.install_status,
            "update_status": row.update_status, "last_checked_at": row.last_checked_at,
            "enabled": row.enabled, "config": row.config}


def verify_file_sha256(path: str, expected: str) -> dict:
    candidate = shutil.which(path) or path
    try:
        with open(candidate, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    except OSError as exc:
        return {"ok": False, "error": f"无法读取文件: {exc}"}
    expected = (expected or "").lower().strip()
    if not expected:
        return {"ok": False, "actual": digest, "error": "未提供期望 SHA-256，无法做完整性判定"}
    return {"ok": digest == expected, "actual": digest, "expected": expected}


async def verify_component(db: AsyncSession, organization_id: str, component_id: str,
                           path: str) -> dict:
    row = await get_component(db, organization_id, component_id)
    result = verify_file_sha256(path, row.sha256)
    row.last_checked_at = _now()
    if result.get("ok"):
        row.install_status = "verified"
    await db.flush()
    return {"component_id": row.id, "component_key": row.component_key, **result}
