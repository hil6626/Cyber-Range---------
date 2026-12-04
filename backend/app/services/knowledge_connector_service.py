"""多源安全知识连接器。

目标不是“多抓几个网页”，而是把外部情报源纳入统一生命周期：
Source ID / 官方 URL / 许可证 / 认证 / 同步模式 / 断点 / 版本 / 去重 / 哈希 /
审核 / 健康 / 重试 / 回滚。

实现方式：
- 每个 source_key 对应一个真实官方入口与解析器；解析失败显式报错，不产生假数据；
- 所有条目先进入 pending 审核，审核通过后才进入 RAG 与向量索引；
- 条目按 (organization, source, external_id) 去重，内容哈希变化才更新；
- 同步运行记录保存前后断点，支持恢复与人工回滚（删除/撤回条目由审核操作完成）。
"""
from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import socket
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from defusedxml import ElementTree as ET
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, validation_error
from app.models.extended import (
    KnowledgeItem,
    KnowledgeSource,
    KnowledgeSyncRun,
)
from app.services import embedding_service, secret_service, vector_store


class KnowledgeSourceError(AppError):
    def __init__(self, code: str, message: str, status_code: int = 502):
        super().__init__(code, message, status_code)


BUILTIN_SOURCES: List[dict] = [
    {
        "source_key": "nvd", "name": "NVD CVE API", "source_type": "vulnerability",
        "base_url": "https://services.nvd.nist.gov/rest/json",
        "auth_type": "api_key", "sync_mode": "incremental", "interval_minutes": 1440,
        "license": "Public Domain",
        "config": {"page_size": 100, "max_pages": 5, "lookback_days": 7, "auto_sync": False},
    },
    {
        "source_key": "cisa_kev", "name": "CISA Known Exploited Vulnerabilities",
        "source_type": "vulnerability",
        "base_url": "https://www.cisa.gov/sites/default/files/feeds",
        "auth_type": "none", "sync_mode": "incremental", "interval_minutes": 1440,
        "license": "Public Domain", "config": {"auto_sync": False},
    },
    {
        "source_key": "cve_program", "name": "CVE Program (CVE Services)",
        "source_type": "vulnerability", "base_url": "https://cveawg.mitre.org/api",
        "auth_type": "none", "sync_mode": "query", "interval_minutes": 1440,
        "license": "CVE Terms of Use",
        "config": {"cve_ids": [], "auto_sync": False},
    },
    {
        "source_key": "osv", "name": "OSV", "source_type": "dependency",
        "base_url": "https://api.osv.dev/v1", "auth_type": "none",
        "sync_mode": "query", "interval_minutes": 1440, "license": "CC-BY-4.0",
        "config": {"packages": [], "auto_sync": False},
    },
    {
        "source_key": "cwe", "name": "MITRE CWE", "source_type": "weakness",
        "base_url": "https://cwe.mitre.org/data/xml", "auth_type": "none",
        "sync_mode": "full", "interval_minutes": 10080, "license": "CWE Terms of Use",
        "config": {"auto_sync": False},
    },
    {
        "source_key": "capec", "name": "MITRE CAPEC", "source_type": "attack_pattern",
        "base_url": "https://capec.mitre.org/data/xml", "auth_type": "none",
        "sync_mode": "full", "interval_minutes": 10080, "license": "CAPEC Terms of Use",
        "config": {"auto_sync": False},
    },
    {
        "source_key": "attack", "name": "MITRE ATT&CK Enterprise", "source_type": "attack_technique",
        "base_url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master",
        "auth_type": "none", "sync_mode": "full", "interval_minutes": 10080,
        "license": "MITRE ATT&CK Terms of Use", "config": {"auto_sync": False},
    },
    {
        "source_key": "d3fend", "name": "MITRE D3FEND", "source_type": "defensive_technique",
        "base_url": "https://d3fend.mitre.org", "auth_type": "none",
        "sync_mode": "full", "interval_minutes": 10080, "license": "MITRE D3FEND Terms of Use",
        "config": {"auto_sync": False},
    },
    {
        "source_key": "github_advisory", "name": "GitHub Advisory Database",
        "source_type": "dependency", "base_url": "https://api.github.com",
        "auth_type": "bearer", "sync_mode": "incremental", "interval_minutes": 720,
        "license": "CC-BY-4.0", "config": {"per_page": 100, "max_pages": 3, "auto_sync": False},
    },
    {
        "source_key": "msrc", "name": "Microsoft Security Response Center",
        "source_type": "vendor_advisory", "base_url": "https://api.msrc.microsoft.com",
        "auth_type": "api_key", "sync_mode": "incremental", "interval_minutes": 720,
        "license": "Microsoft Terms", "config": {"max_items": 200, "auto_sync": False},
    },
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(text[:len(fmt) + 2], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _text(value: Any, limit: int = 8000) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def _stable_hash(item: dict) -> str:
    raw = json.dumps(item, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


async def ensure_defaults(db: AsyncSession, organization_id: str) -> int:
    existing = (await db.execute(
        select(KnowledgeSource.source_key).where(KnowledgeSource.organization_id == organization_id)
    )).scalars().all()
    created = 0
    for item in BUILTIN_SOURCES:
        if item["source_key"] in existing:
            continue
        db.add(KnowledgeSource(
            organization_id=organization_id, source_key=item["source_key"], name=item["name"],
            source_type=item["source_type"], base_url=item["base_url"],
            auth_type=item["auth_type"], sync_mode=item["sync_mode"],
            interval_minutes=item["interval_minutes"], license=item["license"],
            enabled=True, status="configured", config=item["config"],
        ))
        created += 1
    if created:
        await db.flush()
    return created


async def list_sources(db: AsyncSession, organization_id: str) -> List[KnowledgeSource]:
    return (await db.execute(
        select(KnowledgeSource).where(KnowledgeSource.organization_id == organization_id)
        .order_by(KnowledgeSource.source_type, KnowledgeSource.source_key)
    )).scalars().all()


async def get_source(db: AsyncSession, organization_id: str, source_id: str) -> KnowledgeSource:
    row = (await db.execute(
        select(KnowledgeSource).where(KnowledgeSource.id == source_id,
                                      KnowledgeSource.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise not_found("知识源")
    return row


def source_dict(row: KnowledgeSource) -> dict:
    return {
        "id": row.id, "source_key": row.source_key, "name": row.name,
        "source_type": row.source_type, "base_url": row.base_url, "auth_type": row.auth_type,
        "credential_ref": row.credential_ref, "sync_mode": row.sync_mode,
        "interval_minutes": row.interval_minutes, "license": row.license,
        "enabled": row.enabled, "status": row.status, "checkpoint": row.checkpoint,
        "last_sync_at": row.last_sync_at, "last_error": row.last_error,
        "source_version": row.source_version, "config": row.config,
    }


async def _auth_headers(db: AsyncSession, organization_id: str, source: KnowledgeSource) -> dict:
    if not source.credential_ref:
        # GitHub Advisory / NVD 可用部署方注入的全局密钥提高限额；仍不会写入日志。
        if source.source_key == "github_advisory" and settings.github_token:
            return {"Authorization": f"Bearer {settings.github_token}"}
        if source.source_key == "nvd" and settings.nvd_api_key:
            return {"apiKey": settings.nvd_api_key}
        return {}
    secret = await secret_service.get_secret(db, organization_id, source.credential_ref)
    if secret is None:
        raise KnowledgeSourceError("KNOWLEDGE_CREDENTIAL_MISSING",
                                   f"知识源凭据 {source.credential_ref} 不存在", 503)
    if source.auth_type == "api_key":
        key = str(secret).strip()
        if source.source_key == "nvd":
            return {"apiKey": key}
        if source.source_key == "msrc":
            return {"api-key": key}
        header = str((source.config or {}).get("api_key_header", "X-API-Key"))
        return {header: key}
    if source.auth_type == "bearer":
        return {"Authorization": f"Bearer {secret}"}
    return {}


def _assert_source_egress(source: KnowledgeSource) -> None:
    """阻止知识源访问云元数据/回环；官方源与内网镜像不受影响。"""
    host = (urlparse(source.base_url).hostname or "")
    if not host:
        raise KnowledgeSourceError("SOURCE_URL_MISSING", "知识源缺少 base_url", 503)
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise KnowledgeSourceError("SOURCE_DNS_FAILED", f"知识源主机无法解析: {host}", 502) from exc
    blocked = [cidr.strip() for cidr in settings.connector_blocked_cidrs.split(",") if cidr.strip()]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in ipaddress.ip_network(cidr) for cidr in blocked):
            raise KnowledgeSourceError("SOURCE_EGRESS_BLOCKED",
                                       f"知识源目标 {ip} 命中禁止网段（元数据/回环保护）", 400)


async def _get_json(source: KnowledgeSource, path: str, headers: dict, params: Optional[dict] = None,
                    timeout: int = 60) -> Any:
    _assert_source_egress(source)
    url = source.base_url.rstrip("/") + "/" + path.lstrip("/")
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers=headers, params=params or {})
            if resp.status_code >= 400:
                raise KnowledgeSourceError(f"SOURCE_HTTP_{resp.status_code}",
                                           f"{source.source_key} HTTP {resp.status_code}", 502)
            return resp.json()
    except KnowledgeSourceError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise KnowledgeSourceError("SOURCE_FETCH_FAILED",
                                   f"{source.source_key} 获取失败: {exc.__class__.__name__}", 502) from exc


async def _get_bytes(source: KnowledgeSource, path: str, headers: dict, timeout: int = 90) -> bytes:
    _assert_source_egress(source)
    url = source.base_url.rstrip("/") + "/" + path.lstrip("/")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.get(url, headers=headers)
        if resp.status_code >= 400:
            raise KnowledgeSourceError(f"SOURCE_HTTP_{resp.status_code}",
                                       f"{source.source_key} HTTP {resp.status_code}", 502)
        if len(resp.content) > 80 * 1024 * 1024:
            raise KnowledgeSourceError("SOURCE_TOO_LARGE", "知识源响应超过 80MB 上限", 502)
        return resp.content


async def _post_json(source: KnowledgeSource, path: str, headers: dict, body: dict) -> Any:
    url = source.base_url.rstrip("/") + "/" + path.lstrip("/")
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(url, headers=headers, json=body)
            if resp.status_code >= 400:
                raise KnowledgeSourceError(f"SOURCE_HTTP_{resp.status_code}",
                                           f"{source.source_key} HTTP {resp.status_code}", 502)
            return resp.json()
    except KnowledgeSourceError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise KnowledgeSourceError("SOURCE_FETCH_FAILED",
                                   f"{source.source_key} 获取失败: {exc.__class__.__name__}", 502) from exc


def _nvd_item(vuln: dict) -> dict:
    cve = vuln.get("cve") or {}
    cve_id = str(cve.get("id", ""))
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "")
    metrics = cve.get("metrics") or {}
    score = None
    severity = "unknown"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData") or {}
            score = data.get("baseScore")
            severity = str(data.get("baseSeverity") or arr[0].get("baseSeverity") or "unknown").lower()
            break
    weaknesses = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            if d.get("value"):
                weaknesses.append(d["value"])
    cpes = []
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                if match.get("criteria"):
                    cpes.append(match["criteria"])
    refs = cve.get("references", []) or []
    return {
        "external_id": cve_id, "item_type": "cve", "title": cve_id,
        "summary": _text(desc, 1200), "content": _text(desc),
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "severity": severity, "cvss_score": float(score) if score is not None else None,
        "published_at": _parse_dt(cve.get("published")),
        "modified_at": _parse_dt(cve.get("lastModified")),
        "cve_ids": [cve_id], "cwe_ids": weaknesses, "cpe": cpes,
        "tags": ["NVD", "CVE"], "raw": vuln,
        "source_version": str(cve.get("vulnStatus", "")),
    }


def _kev_item(v: dict) -> dict:
    cve = str(v.get("cveID", ""))
    return {
        "external_id": cve, "item_type": "kev", "title": f"{cve} {v.get('vulnerabilityName', '')}".strip(),
        "summary": _text(v.get("shortDescription"), 1500),
        "content": _text(" ".join(str(v.get(k, "")) for k in
                                  ("shortDescription", "requiredAction", "vendorProject", "product"))),
        "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog#{cve}",
        "severity": "high", "published_at": _parse_dt(v.get("dateAdded")),
        "cve_ids": [cve], "cwe_ids": [], "cpe": [],
        "tags": ["CISA KEV", "known_exploited", str(v.get("knownRansomwareCampaignUse", ""))],
        "raw": v, "source_version": "kev",
    }


def _cve_program_item(data: dict) -> dict:
    containers = data.get("containers") or {}
    cna = containers.get("cna") or {}
    cve_id = str(data.get("cveMetadata", {}).get("cveId", ""))
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang") == "en"),
                next((d.get("value", "") for d in cna.get("descriptions", [])), ""))
    metrics = cna.get("metrics") or []
    score = None
    severity = "unknown"
    if metrics:
        cvss = (metrics[0].get("cvssV3_1") or metrics[0].get("cvssV3_0") or {})
        score = cvss.get("baseScore")
        severity = str(cvss.get("baseSeverity") or "unknown").lower()
    problems = [p.get("description", {}).get("value", "") for p in cna.get("problemTypes", []) or []]
    affected = cna.get("affected") or []
    return {
        "external_id": cve_id, "item_type": "cve", "title": cve_id,
        "summary": _text(desc, 1200), "content": _text(desc), "url": f"https://www.cve.org/CVERecord?id={cve_id}",
        "severity": severity, "cvss_score": float(score) if score is not None else None,
        "published_at": _parse_dt(data.get("cveMetadata", {}).get("datePublished")),
        "modified_at": _parse_dt(data.get("cveMetadata", {}).get("dateUpdated")),
        "cve_ids": [cve_id], "cwe_ids": problems,
        "cpe": [str(a.get("product", "")) for a in affected if a.get("product")],
        "affected": affected, "tags": ["CVE Program"], "raw": data,
        "source_version": str(data.get("cveMetadata", {}).get("state", "")),
    }


def _osv_item(v: dict) -> dict:
    vid = str(v.get("id", ""))
    aliases = v.get("aliases") or []
    cves = [a for a in aliases if str(a).startswith("CVE-")]
    affected = v.get("affected") or []
    packages = []
    ranges = []
    for a in affected:
        pkg = a.get("package") or {}
        if pkg.get("name"):
            packages.append({"ecosystem": pkg.get("ecosystem", ""), "name": pkg.get("name")})
        for r in a.get("ranges", []) or []:
            ranges.append(r)
    return {
        "external_id": vid, "item_type": "osv", "title": f"{vid} {v.get('summary', '')}".strip(),
        "summary": _text(v.get("summary") or v.get("details"), 1500),
        "content": _text(v.get("details")), "url": f"https://osv.dev/vulnerability/{vid}",
        "severity": "high" if v.get("database_specific", {}).get("severity") else "unknown",
        "published_at": _parse_dt(v.get("published")), "modified_at": _parse_dt(v.get("modified")),
        "cve_ids": cves, "cwe_ids": [v.get("database_specific", {}).get("cwe_ids", [])] if isinstance(
            v.get("database_specific", {}).get("cwe_ids"), list) else [],
        "cpe": packages, "affected": affected, "tags": ["OSV"] + [str(a) for a in aliases],
        "raw": v, "source_version": str(v.get("schema_version", "")),
    }


def _xml_items(xml_content: bytes, source_key: str) -> List[dict]:
    root = ET.fromstring(xml_content)
    items: List[dict] = []
    if source_key == "cwe":
        for weakness in root.iter():
            if not weakness.tag.lower().endswith("weakness"):
                continue
            wid = weakness.attrib.get("ID") or ""
            name = weakness.attrib.get("Name") or ""
            desc = ""
            for child in weakness.iter():
                if child.tag.lower().endswith("description") and child.text:
                    desc = child.text.strip()
                    break
            if not wid:
                continue
            items.append({
                "external_id": f"CWE-{wid}", "item_type": "cwe",
                "title": f"CWE-{wid} {name}".strip(), "summary": _text(desc, 1200),
                "content": _text(desc), "url": f"https://cwe.mitre.org/data/definitions/{wid}.html",
                "severity": "info", "cwe_ids": [f"CWE-{wid}"], "tags": ["CWE"],
                "raw": {"id": wid, "name": name, "description": desc}, "source_version": "cwec",
            })
    elif source_key == "capec":
        for capec in root.iter():
            if not capec.tag.lower().endswith("capec"):
                continue
            cid = capec.attrib.get("ID") or ""
            name = capec.attrib.get("Name") or ""
            desc = ""
            for child in capec.iter():
                if child.tag.lower().endswith("description") and child.text:
                    desc = child.text.strip()
                    break
            if not cid:
                continue
            items.append({
                "external_id": f"CAPEC-{cid}", "item_type": "capec",
                "title": f"CAPEC-{cid} {name}".strip(), "summary": _text(desc, 1200),
                "content": _text(desc), "url": f"https://capec.mitre.org/data/definitions/{cid}.html",
                "severity": "info", "tags": ["CAPEC"],
                "raw": {"id": cid, "name": name, "description": desc}, "source_version": "capec",
            })
    return items


def _attack_items(data: dict) -> List[dict]:
    items: List[dict] = []
    for obj in data.get("objects", []) or []:
        if obj.get("type") != "attack-pattern":
            continue
        ext = obj.get("external_references") or []
        attack_id = next((r.get("external_id") for r in ext if r.get("source_name") == "mitre-attack"), "")
        if not attack_id:
            continue
        phases = obj.get("kill_chain_phases") or []
        items.append({
            "external_id": attack_id, "item_type": "attack_technique",
            "title": f"{attack_id} {obj.get('name', '')}".strip(),
            "summary": _text(obj.get("description"), 1200),
            "content": _text(obj.get("description")), "url": f"https://attack.mitre.org/techniques/{attack_id}/",
            "severity": "info", "tags": ["ATT&CK"] + [p.get("phase_name", "") for p in phases],
            "raw": obj, "source_version": "enterprise-attack",
        })
    return items


def _d3fend_items(xml_content: bytes) -> List[dict]:
    root = ET.fromstring(xml_content)
    items: List[dict] = []
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag != "Class":
            continue
        about = ""
        for k, v in elem.attrib.items():
            if k.split("}")[-1] == "about":
                about = v
        label = ""
        description = ""
        for child in elem:
            ctag = child.tag.split("}")[-1]
            if ctag == "label" and child.text:
                label = child.text.strip()
            elif ctag in ("comment", "description") and child.text:
                description = child.text.strip()
        if not about or not label:
            continue
        key = about.rsplit("/", 1)[-1]
        items.append({
            "external_id": key, "item_type": "d3fend_technique",
            "title": f"{key} {label}".strip(), "summary": _text(description, 1200),
            "content": _text(description), "url": f"https://d3fend.mitre.org/technique/{label}/",
            "severity": "info", "tags": ["D3FEND"], "raw": {"about": about, "label": label},
            "source_version": "d3fend",
        })
    return items


def _github_advisory_item(v: dict) -> dict:
    gid = str(v.get("ghsa_id", ""))
    cves = [v.get("cve_id")] if v.get("cve_id") else []
    vulns = v.get("vulnerabilities") or []
    affected = []
    for pkg in vulns:
        affected.append({"ecosystem": (pkg.get("package") or {}).get("ecosystem", ""),
                         "name": (pkg.get("package") or {}).get("name", ""),
                         "vulnerable_range": pkg.get("vulnerable_version_range", "")})
    return {
        "external_id": gid, "item_type": "github_advisory", "title": f"{gid} {v.get('summary', '')}".strip(),
        "summary": _text(v.get("summary") or v.get("description"), 1500),
        "content": _text(v.get("description")), "url": v.get("html_url") or f"https://github.com/advisories/{gid}",
        "severity": str(v.get("severity") or "unknown").lower(),
        "cvss_score": (v.get("cvss") or {}).get("score"),
        "published_at": _parse_dt(v.get("published_at")), "modified_at": _parse_dt(v.get("updated_at")),
        "cve_ids": cves, "cwe_ids": v.get("cwe_ids") or [], "affected": affected,
        "tags": ["GitHub Advisory"], "raw": v, "source_version": "github-advisory",
    }


def _msrc_items(data: Any) -> List[dict]:
    raw_items = data.get("value") if isinstance(data, dict) else data
    if not isinstance(raw_items, list):
        raw_items = []
    items: List[dict] = []
    for v in raw_items:
        cve = str(v.get("cveNumber") or v.get("cve") or v.get("id") or "")
        if not cve:
            continue
        items.append({
            "external_id": cve, "item_type": "vendor_advisory",
            "title": f"{cve} {v.get('title', '')}".strip(),
            "summary": _text(v.get("description") or v.get("title"), 1200),
            "content": _text(v.get("description") or v.get("title")),
            "url": v.get("url") or f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
            "severity": str(v.get("severity") or "unknown").lower(),
            "published_at": _parse_dt(v.get("releaseDate") or v.get("published")),
            "cve_ids": [cve], "tags": ["MSRC", "Microsoft"],
            "raw": v, "source_version": "msrc",
        })
    return items


async def sync_source(db: AsyncSession, organization_id: str, source_id: str,
                      requested_by: Optional[str] = None) -> dict:
    source = await get_source(db, organization_id, source_id)
    if not source.enabled:
        raise validation_error("知识源未启用")
    run = KnowledgeSyncRun(
        organization_id=organization_id, source_id=source.id,
        status="running", mode=source.sync_mode,
        checkpoint_before=source.checkpoint or {}, started_at=_now(),
    )
    db.add(run)
    await db.flush()
    headers = await _auth_headers(db, organization_id, source)
    fetched: List[dict] = []
    checkpoint_after: dict = dict(source.checkpoint or {})
    try:
        if source.source_key == "nvd":
            fetched, checkpoint_after = await _sync_nvd(source, headers)
        elif source.source_key == "cisa_kev":
            fetched, checkpoint_after = await _sync_kev(source, headers)
        elif source.source_key == "cve_program":
            fetched, checkpoint_after = await _sync_cve_program(source, headers)
        elif source.source_key == "osv":
            fetched, checkpoint_after = await _sync_osv(source, headers)
        elif source.source_key == "cwe":
            fetched, checkpoint_after = await _sync_cwe(source, headers)
        elif source.source_key == "capec":
            fetched, checkpoint_after = await _sync_capec(source, headers)
        elif source.source_key == "attack":
            fetched, checkpoint_after = await _sync_attack(source, headers)
        elif source.source_key == "d3fend":
            fetched, checkpoint_after = await _sync_d3fend(source, headers)
        elif source.source_key == "github_advisory":
            fetched, checkpoint_after = await _sync_github_advisory(source, headers, db, organization_id)
        elif source.source_key == "msrc":
            fetched, checkpoint_after = await _sync_msrc(source, headers)
        else:
            raise KnowledgeSourceError("KNOWLEDGE_SOURCE_UNSUPPORTED",
                                       f"暂不支持的知识源 {source.source_key}", 400)
        created = updated = skipped = 0
        for item in fetched:
            result = await _upsert_item(db, organization_id, source, item)
            if result == "created":
                created += 1
            elif result == "updated":
                updated += 1
            else:
                skipped += 1
        run.fetched = len(fetched)
        run.created = created
        run.updated = updated
        run.skipped = skipped
        run.status = "completed"
        run.checkpoint_after = checkpoint_after
        run.finished_at = _now()
        source.checkpoint = checkpoint_after
        source.last_sync_at = run.finished_at
        source.status = "healthy"
        source.last_error = ""
        source.source_version = str(checkpoint_after.get("version", source.source_version or ""))
        await db.flush()
        return {"run_id": run.id, "source_key": source.source_key, "status": run.status,
                "fetched": run.fetched, "created": created, "updated": updated,
                "skipped": skipped, "checkpoint": checkpoint_after}
    except Exception as exc:  # noqa: BLE001
        run.status = "failed"
        run.error = str(getattr(exc, "message", exc))[:2000]
        run.finished_at = _now()
        source.status = "degraded"
        source.last_error = run.error
        await db.flush()
        if isinstance(exc, AppError):
            raise
        raise KnowledgeSourceError("KNOWLEDGE_SYNC_FAILED", run.error) from exc


async def _upsert_item(db: AsyncSession, organization_id: str, source: KnowledgeSource,
                       item: dict) -> str:
    external_id = str(item.get("external_id", "")).strip()
    if not external_id:
        return "skipped"
    content_hash = _stable_hash(item)
    existing = (await db.execute(
        select(KnowledgeItem).where(KnowledgeItem.organization_id == organization_id,
                                    KnowledgeItem.source_id == source.id,
                                    KnowledgeItem.external_id == external_id)
    )).scalar_one_or_none()
    if existing is not None:
        if existing.content_hash == content_hash:
            return "skipped"
        existing.title = _text(item.get("title"), 500)
        existing.summary = item.get("summary", "")
        existing.content = item.get("content", "")
        existing.url = item.get("url", "")
        existing.severity = item.get("severity", "unknown")
        existing.cvss_score = item.get("cvss_score")
        existing.published_at = item.get("published_at")
        existing.modified_at = item.get("modified_at")
        existing.content_hash = content_hash
        existing.license = source.license
        existing.tags = item.get("tags", [])
        existing.cve_ids = item.get("cve_ids", [])
        existing.cwe_ids = item.get("cwe_ids", [])
        existing.cpe = item.get("cpe", [])
        existing.affected = item.get("affected", [])
        existing.raw = item.get("raw", {})
        existing.source_version = item.get("source_version", "")
        existing.review_status = "pending"
        existing.index_status = "not_indexed"
        return "updated"
    db.add(KnowledgeItem(
        organization_id=organization_id, source_id=source.id, external_id=external_id,
        item_type=item.get("item_type", source.source_type), title=_text(item.get("title"), 500),
        summary=item.get("summary", ""), content=item.get("content", ""),
        url=item.get("url", ""), severity=item.get("severity", "unknown"),
        cvss_score=item.get("cvss_score"), published_at=item.get("published_at"),
        modified_at=item.get("modified_at"), source_version=item.get("source_version", ""),
        content_hash=content_hash, review_status="pending", license=source.license,
        tags=item.get("tags", []), cve_ids=item.get("cve_ids", []),
        cwe_ids=item.get("cwe_ids", []), cpe=item.get("cpe", []), affected=item.get("affected", []),
        raw=item.get("raw", {}), index_status="not_indexed",
    ))
    return "created"


async def _sync_nvd(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    page_size = int((source.config or {}).get("page_size", 100))
    max_pages = int((source.config or {}).get("max_pages", 5))
    lookback = int((source.config or {}).get("lookback_days", 7))
    end = _now()
    checkpoint = source.checkpoint or {}
    last_sync = _parse_dt(checkpoint.get("last_sync")) if isinstance(checkpoint, dict) else None
    # 增量从上次成功断点前 1 小时开始，容忍 NVD 索引延迟；没有断点才回看 lookback_days。
    start = (last_sync - timedelta(hours=1)) if last_sync else (end - timedelta(days=lookback))
    items: List[dict] = []
    for page in range(max_pages):
        data = await _get_json(source, "/cves/2.0", headers, {
            "resultsPerPage": page_size, "startIndex": page * page_size,
            "lastModStartDate": start.isoformat().replace("+00:00", "Z"),
            "lastModEndDate": end.isoformat().replace("+00:00", "Z"),
        })
        for vuln in data.get("vulnerabilities", []) or []:
            items.append(_nvd_item(vuln))
        if len(data.get("vulnerabilities", []) or []) < page_size:
            break
    return items, {"last_sync": end.isoformat(), "window_start": start.isoformat(), "version": "2.0"}


async def _sync_kev(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    data = await _get_json(source, "/known_exploited_vulnerabilities.json", headers)
    items = [_kev_item(v) for v in data.get("vulnerabilities", []) or []]
    return items, {"catalog_version": data.get("catalogVersion", ""),
                   "date_released": data.get("dateReleased", ""),
                   "last_sync": _now().isoformat(), "version": "kev"}


async def _sync_cve_program(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    ids = [str(x).strip().upper() for x in (source.config or {}).get("cve_ids", []) if str(x).strip()]
    if not ids:
        raise KnowledgeSourceError("KNOWLEDGE_QUERY_REQUIRED",
                                   "CVE Program 源需要先在 config.cve_ids 配置要同步的 CVE 编号", 400)
    items = []
    for cve_id in ids[:500]:
        data = await _get_json(source, f"/cve/{cve_id}", headers)
        items.append(_cve_program_item(data))
    return items, {"last_sync": _now().isoformat(), "cve_ids": ids[:500], "version": "cve5"}


async def _sync_osv(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    packages = (source.config or {}).get("packages", [])
    if not packages:
        raise KnowledgeSourceError("KNOWLEDGE_QUERY_REQUIRED",
                                   "OSV 源需要配置 config.packages（name/ecosystem）后再同步", 400)
    queries = [{"package": {"name": p.get("name"), "ecosystem": p.get("ecosystem")},
                **({"version": p.get("version")} if p.get("version") else {})}
               for p in packages if p.get("name") and p.get("ecosystem")]
    if not queries:
        raise KnowledgeSourceError("KNOWLEDGE_QUERY_REQUIRED", "OSV packages 配置不完整", 400)
    data = await _post_json(source, "/querybatch", headers, {"queries": queries})
    items: List[dict] = []
    for result in data.get("results", []) or []:
        for vuln in result.get("vulns", []) or []:
            items.append(_osv_item(vuln))
    return items, {"last_sync": _now().isoformat(), "packages": packages[:100], "version": "osv"}


async def _sync_cwe(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    content = await _get_bytes(source, "/cwec_latest.xml.zip", headers)
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        xml_name = next((n for n in archive.namelist() if n.lower().endswith(".xml")), "")
        if not xml_name:
            raise KnowledgeSourceError("KNOWLEDGE_PARSE_FAILED", "CWE 压缩包不含 XML", 502)
        xml_content = archive.read(xml_name)
    items = _xml_items(xml_content, "cwe")
    return items, {"last_sync": _now().isoformat(), "version": "cwec-latest"}


async def _sync_capec(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    content = await _get_bytes(source, "/capec_latest.xml", headers)
    items = _xml_items(content, "capec")
    return items, {"last_sync": _now().isoformat(), "version": "capec-latest"}


async def _sync_attack(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    data = await _get_json(source, "/enterprise-attack/enterprise-attack.json", headers,
                           timeout=120)
    items = _attack_items(data)
    return items, {"last_sync": _now().isoformat(), "version": "enterprise-attack",
                   "stix_objects": len(data.get("objects", []) or [])}


async def _sync_d3fend(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    content = await _get_bytes(source, "/ontologies/d3fend.owl", headers)
    items = _d3fend_items(content)
    return items, {"last_sync": _now().isoformat(), "version": "d3fend-owl"}


async def _sync_github_advisory(source: KnowledgeSource, headers: dict,
                                db: AsyncSession, organization_id: str) -> Tuple[List[dict], dict]:
    if not headers.get("Authorization"):
        source_secret = await secret_service.get_secret(db, organization_id,
                                                       source.credential_ref) if source.credential_ref else None
        if source_secret:
            headers["Authorization"] = f"Bearer {source_secret}"
    per_page = int((source.config or {}).get("per_page", 100))
    max_pages = int((source.config or {}).get("max_pages", 3))
    items: List[dict] = []
    for page in range(1, max_pages + 1):
        data = await _get_json(source, "/advisories", headers,
                               {"per_page": per_page, "page": page, "direction": "desc"})
        if not isinstance(data, list) or not data:
            break
        items.extend(_github_advisory_item(v) for v in data)
        if len(data) < per_page:
            break
    return items, {"last_sync": _now().isoformat(), "version": "github-advisory"}


async def _sync_msrc(source: KnowledgeSource, headers: dict) -> Tuple[List[dict], dict]:
    data = await _get_json(source, "/sug/v2.0/en-US/vulnerability", headers)
    items = _msrc_items(data)
    max_items = int((source.config or {}).get("max_items", 200))
    return items[:max_items], {"last_sync": _now().isoformat(), "version": "msrc-sug-v2"}


async def list_items(db: AsyncSession, organization_id: str, source_id: Optional[str] = None,
                     review_status: Optional[str] = None, q: Optional[str] = None,
                     limit: int = 100) -> List[KnowledgeItem]:
    stmt = select(KnowledgeItem).where(KnowledgeItem.organization_id == organization_id)
    if source_id:
        stmt = stmt.where(KnowledgeItem.source_id == source_id)
    if review_status:
        stmt = stmt.where(KnowledgeItem.review_status == review_status)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(KnowledgeItem.title.ilike(like), KnowledgeItem.summary.ilike(like),
                              KnowledgeItem.external_id.ilike(like)))
    return (await db.execute(stmt.order_by(KnowledgeItem.published_at.desc().nullslast(),
                                           KnowledgeItem.created_at.desc())
                             .limit(min(limit, 500)))).scalars().all()


async def review_item(db: AsyncSession, organization_id: str, item_id: str, decision: str,
                      reviewer_id: str, comment: str = "") -> KnowledgeItem:
    if decision not in ("approved", "rejected", "withdrawn", "pending"):
        raise validation_error("审核决定必须是 approved/rejected/withdrawn/pending")
    item = (await db.execute(
        select(KnowledgeItem).where(KnowledgeItem.id == item_id,
                                    KnowledgeItem.organization_id == organization_id)
    )).scalar_one_or_none()
    if item is None:
        raise not_found("知识条目")
    item.review_status = decision
    item.reviewed_by = reviewer_id
    item.index_status = "not_indexed" if decision != "approved" else "pending_index"
    await db.flush()
    return item


async def index_approved_items(db: AsyncSession, organization_id: str,
                               source_id: Optional[str] = None) -> dict:
    stmt = select(KnowledgeItem).where(KnowledgeItem.organization_id == organization_id,
                                       KnowledgeItem.review_status == "approved")
    if source_id:
        stmt = stmt.where(KnowledgeItem.source_id == source_id)
    items = (await db.execute(stmt.limit(5000))).scalars().all()
    if not items:
        return {"indexed": 0, "backend": "none", "provider": None, "degraded": False}
    texts = [(i.title + "\n" + (i.summary or i.content or ""))[:4000] for i in items]
    vectors, provider, degraded = await embedding_service.embed_texts(texts)
    points = [{
        "id": item.id, "vector": vector,
        "payload": {"organization_id": organization_id, "item_id": item.id,
                    "source_id": item.source_id, "external_id": item.external_id,
                    "item_type": item.item_type, "title": item.title, "text": texts[idx][:2000],
                    "url": item.url, "review_status": "approved"},
    } for idx, (item, vector) in enumerate(zip(items, vectors))]
    backend = await vector_store.upsert(organization_id, points, len(vectors[0]))
    for item in items:
        item.index_status = "indexed" if backend == "qdrant" else "indexed_local"
    await db.flush()
    return {"indexed": len(points), "backend": backend, "provider": provider, "degraded": degraded}


async def due_sources(db: AsyncSession, organization_id: str) -> List[KnowledgeSource]:
    rows = (await db.execute(
        select(KnowledgeSource).where(KnowledgeSource.organization_id == organization_id,
                                      KnowledgeSource.enabled == True)  # noqa: E712
    )).scalars().all()
    due: List[KnowledgeSource] = []
    now = _now()
    for row in rows:
        auto = bool((row.config or {}).get("auto_sync", False))
        if not auto:
            continue
        if row.last_sync_at is None or row.last_sync_at <= now - timedelta(minutes=row.interval_minutes):
            due.append(row)
    return due


async def health(db: AsyncSession, organization_id: str) -> dict:
    rows = await list_sources(db, organization_id)
    return {
        "sources": len(rows),
        "healthy": sum(1 for r in rows if r.status == "healthy"),
        "degraded": sum(1 for r in rows if r.status == "degraded"),
        "configured": sum(1 for r in rows if r.status in ("configured", "unknown")),
        "items": await db.scalar(select(func.count()).select_from(KnowledgeItem)
                                 .where(KnowledgeItem.organization_id == organization_id)),
        "pending_review": await db.scalar(select(func.count()).select_from(KnowledgeItem)
                                          .where(KnowledgeItem.organization_id == organization_id,
                                                 KnowledgeItem.review_status == "pending")),
    }
