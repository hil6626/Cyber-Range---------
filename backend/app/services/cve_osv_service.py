"""OSV 依赖漏洞查询：真实公共漏洞数据源，默认关闭，显式开启才发起网络请求。

只发送包名、版本与生态，不发送源码；结果仅作为知识线索，不是已验证漏洞结论。
"""
from __future__ import annotations

import asyncio
import re
from typing import Optional

import httpx

from app.core.config import settings

_ECOSYSTEMS = {
    "package.json": "npm",
    "pom.xml": "Maven",
    "go.mod": "Go",
    "requirements.txt": "PyPI",
    "Pipfile": "PyPI",
    "pyproject.toml": "PyPI",
}


def ecosystem_for(filename: str) -> str:
    return _ECOSYSTEMS.get(filename.split("/")[-1], "")


def _exact_version(raw: str) -> str:
    """只对可确定的单一版本做 OSV 查询；范围表达式交给后续规则/人工。"""
    if not raw:
        return ""
    match = re.fullmatch(r"[=~^]*\s*([0-9][0-9A-Za-z.\-+]*)", raw.strip())
    return match.group(1) if match else ""


def _ranges(vuln: dict, package: str) -> str:
    parts = []
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") != package:
            continue
        for rng in affected.get("ranges", []) or []:
            events = rng.get("events") or []
            for event in events:
                for key in ("introduced", "fixed", "last_affected"):
                    if key in event and event[key] != "0":
                        parts.append(f"{key}:{event[key]}")
    return ",".join(parts[:8])[:500]


async def lookup(package: str, version: str, ecosystem: str) -> dict:
    if not settings.osv_lookup_enabled or not package or not version or not ecosystem:
        return {}
    payload = {"package": {"name": package, "ecosystem": ecosystem}, "version": version}
    try:
        async with httpx.AsyncClient(timeout=6) as client:
            resp = await client.post(settings.osv_api_url.rstrip("/") + "/query", json=payload)
            if resp.status_code != 200:
                return {}
            body = resp.json()
    except Exception:  # noqa: BLE001
        return {}
    vulns = body.get("vulns") or []
    if not vulns:
        return {}
    ids = [v.get("id", "") for v in vulns if v.get("id")]
    return {"cve_refs": ids[:10], "affected_range": _ranges(vulns[0], package),
            "osv_source": "https://osv.dev", "severity": (vulns[0].get("database_specific") or {}).get("severity", "")}


async def enrich_dependencies(deps: list[dict], filename: str) -> list[dict]:
    ecosystem = ecosystem_for(filename)
    if not settings.osv_lookup_enabled or not ecosystem:
        return deps
    sem = asyncio.Semaphore(5)

    async def one(dep: dict) -> dict:
        item = dict(dep)
        version = _exact_version(str(item.get("version_constraint", "")))
        if not version:
            return item
        async with sem:
            result = await lookup(str(item.get("pkg_name", "")), version, ecosystem)
        if result:
            item["affected_range"] = result.get("affected_range", "")
            item["cve_refs"] = result.get("cve_refs", [])
            item["osv_source"] = result.get("osv_source", "")
        return item

    head = await asyncio.gather(*[one(dep) for dep in deps[:20]])
    return list(head) + list(deps[20:])
