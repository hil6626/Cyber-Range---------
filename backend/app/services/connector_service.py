"""统一外部安全连接器框架。

Connector 是平台访问外部安全产品/数据源的唯一入口，业务模块与 Agent 不直接拼接
厂商 URL。每个连接器必须显式声明：
- 类型与官方来源（api / process / data / native）；
- 凭据引用（只从加密保险箱解析，不回发明文）；
- 允许的只读操作、输入/输出 Schema、超时与速率；
- 健康状态、最近成功时间、最近错误与执行证据。

安全边界：
- 只允许执行连接器配置中声明的 operation，不接受任意 URL、任意方法；
- API 连接器只允许 http(s)，生产建议使用 TLS；`verify_tls=false` 仅限明确授权的内网自签环境；
- 进程连接器只允许已登记的可执行文件，参数以数组传入，不经过 shell；
- 所有响应限制大小并写入证据，便于审计与复现。
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
import shutil
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, validation_error
from app.models.extended import ConnectorExecution, ExternalConnector
from app.services import evidence_service, redis_service, secret_service


class ConnectorError(AppError):
    def __init__(self, code: str, message: str, status_code: int = 502):
        super().__init__(code, message, status_code)


BUILTIN_CONNECTORS: List[dict] = [
    {
        "connector_key": "wazuh", "name": "Wazuh", "connector_type": "api",
        "vendor": "Wazuh", "base_url": "", "health_path": "/",
        "auth_type": "basic", "license": "GPLv2",
        "supported_operations": [
            {"name": "alerts", "method": "GET", "path": "/security/alerts",
             "query_schema": {"limit": "int", "q": "str"}},
            {"name": "agents", "method": "GET", "path": "/agents",
             "query_schema": {"limit": "int"}},
        ],
        "docs": "https://documentation.wazuh.com/current/user-manual/api/",
    },
    {
        "connector_key": "defender_endpoint", "name": "Microsoft Defender for Endpoint",
        "connector_type": "api", "vendor": "Microsoft", "base_url": "https://api.security.microsoft.com",
        "health_path": "/api", "auth_type": "bearer", "license": "Commercial",
        "supported_operations": [
            {"name": "alerts", "method": "GET", "path": "/api/alerts",
             "query_schema": {"$top": "int", "$filter": "str"}},
            {"name": "machines", "method": "GET", "path": "/api/machines",
             "query_schema": {"$top": "int"}},
        ],
        "docs": "https://learn.microsoft.com/defender-endpoint/",
    },
    {
        "connector_key": "splunk", "name": "Splunk", "connector_type": "api",
        "vendor": "Splunk", "base_url": "", "health_path": "/services/server/info",
        "auth_type": "bearer", "license": "Commercial",
        "supported_operations": [
            {"name": "search", "method": "POST", "path": "/services/search/jobs",
             "body_schema": {"search": "str", "output_mode": "str"}},
        ],
        "docs": "https://docs.splunk.com/",
    },
    {
        "connector_key": "elastic_security", "name": "Elastic Security", "connector_type": "api",
        "vendor": "Elastic", "base_url": "", "health_path": "/",
        "auth_type": "api_key", "license": "Elastic License / SSPL",
        "supported_operations": [
            {"name": "alerts", "method": "GET", "path": "/api/detection_engine/signals/search",
             "query_schema": {"size": "int"}},
        ],
        "docs": "https://www.elastic.co/guide/index.html",
    },
    {
        "connector_key": "zeek", "name": "Zeek", "connector_type": "data",
        "vendor": "Zeek", "base_url": "", "health_path": "",
        "auth_type": "none", "license": "BSD",
        "supported_operations": [
            {"name": "read_log", "method": "GET", "path": "/logs/current/conn.log",
             "query_schema": {"limit": "int"}},
        ],
        "docs": "https://docs.zeek.org/",
    },
    {
        "connector_key": "suricata", "name": "Suricata", "connector_type": "data",
        "vendor": "OISF", "base_url": "", "health_path": "",
        "auth_type": "none", "license": "GPLv2",
        "supported_operations": [
            {"name": "read_eve", "method": "GET", "path": "/eve.json",
             "query_schema": {"limit": "int"}},
        ],
        "docs": "https://docs.suricata.io/",
    },
    {
        "connector_key": "velociraptor", "name": "Velociraptor", "connector_type": "api",
        "vendor": "Rapid7", "base_url": "", "health_path": "/api/v1/GetServerMonitoringState",
        "auth_type": "bearer", "license": "Apache-2.0",
        "supported_operations": [
            {"name": "clients", "method": "GET", "path": "/api/v1/GetClients",
             "query_schema": {"limit": "int"}},
        ],
        "docs": "https://docs.velociraptor.app/",
    },
    {
        "connector_key": "opencti", "name": "OpenCTI", "connector_type": "api",
        "vendor": "Filigran", "base_url": "", "health_path": "/graphql",
        "auth_type": "bearer", "license": "Apache-2.0",
        "supported_operations": [
            {"name": "indicators", "method": "POST", "path": "/graphql",
             "body_schema": {"query": "str", "variables": "object"}},
        ],
        "docs": "https://docs.opencti.io/",
    },
    {
        "connector_key": "misp", "name": "MISP", "connector_type": "api",
        "vendor": "MISP", "base_url": "", "health_path": "/servers/getVersion",
        "auth_type": "api_key", "license": "AGPL-3.0",
        "supported_operations": [
            {"name": "events", "method": "GET", "path": "/events/index",
             "query_schema": {"limit": "int"}},
        ],
        "docs": "https://www.misp-project.org/documentation/",
    },
    {
        "connector_key": "owasp_zap", "name": "OWASP ZAP", "connector_type": "api",
        "vendor": "OWASP", "base_url": "", "health_path": "/JSON/core/view/version/",
        "auth_type": "api_key", "license": "Apache-2.0",
        "supported_operations": [
            {"name": "alerts", "method": "GET", "path": "/JSON/alert/view/alerts/",
             "query_schema": {"baseurl": "str", "start": "int", "count": "int"}},
        ],
        "docs": "https://www.zaproxy.org/docs/api/",
    },
    {
        "connector_key": "nvd", "name": "NVD CVE API", "connector_type": "data",
        "vendor": "NIST", "base_url": "https://services.nvd.nist.gov/rest/json",
        "health_path": "/cves/2.0?resultsPerPage=1", "auth_type": "api_key",
        "license": "Public Domain",
        "supported_operations": [
            {"name": "cves", "method": "GET", "path": "/cves/2.0",
             "query_schema": {"resultsPerPage": "int", "startIndex": "int"}},
        ],
        "docs": "https://nvd.nist.gov/developers",
    },
    {
        "connector_key": "cisa_kev", "name": "CISA KEV Catalog", "connector_type": "data",
        "vendor": "CISA",
        "base_url": "https://www.cisa.gov/sites/default/files/feeds",
        "health_path": "/known_exploited_vulnerabilities.json", "auth_type": "none",
        "license": "Public Domain",
        "supported_operations": [
            {"name": "catalog", "method": "GET", "path": "/known_exploited_vulnerabilities.json"},
        ],
        "docs": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
    {
        "connector_key": "cve_program", "name": "CVE Program", "connector_type": "data",
        "vendor": "MITRE", "base_url": "https://cveawg.mitre.org/api",
        "health_path": "/cve/CVE-2024-0001", "auth_type": "none",
        "license": "CVE Terms of Use",
        "supported_operations": [
            {"name": "cve", "method": "GET", "path": "/cve/{cve_id}"},
        ],
        "docs": "https://www.cve.org/",
    },
    {
        "connector_key": "osv", "name": "OSV", "connector_type": "data",
        "vendor": "Google", "base_url": "https://api.osv.dev/v1",
        "health_path": "/vulns/GHSA-XXXX", "auth_type": "none", "license": "CC-BY-4.0",
        "supported_operations": [
            {"name": "querybatch", "method": "POST", "path": "/querybatch",
             "body_schema": {"queries": "list"}},
        ],
        "docs": "https://osv.dev/",
    },
    {
        "connector_key": "cwe", "name": "MITRE CWE", "connector_type": "data",
        "vendor": "MITRE", "base_url": "https://cwe.mitre.org/data/xml",
        "health_path": "/cwec_latest.xml.zip", "auth_type": "none",
        "license": "CWE Terms of Use",
        "supported_operations": [{"name": "catalog", "method": "GET", "path": "/cwec_latest.xml.zip"}],
        "docs": "https://cwe.mitre.org/",
    },
    {
        "connector_key": "capec", "name": "MITRE CAPEC", "connector_type": "data",
        "vendor": "MITRE", "base_url": "https://capec.mitre.org/data/xml",
        "health_path": "/capec_latest.xml", "auth_type": "none",
        "license": "CAPEC Terms of Use",
        "supported_operations": [{"name": "catalog", "method": "GET", "path": "/capec_latest.xml"}],
        "docs": "https://capec.mitre.org/",
    },
    {
        "connector_key": "attack", "name": "MITRE ATT&CK", "connector_type": "data",
        "vendor": "MITRE", "base_url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master",
        "health_path": "/index.json", "auth_type": "none", "license": "MITRE ATT&CK Terms of Use",
        "supported_operations": [
            {"name": "enterprise", "method": "GET", "path": "/enterprise-attack/enterprise-attack.json"},
        ],
        "docs": "https://attack.mitre.org/",
    },
    {
        "connector_key": "d3fend", "name": "MITRE D3FEND", "connector_type": "data",
        "vendor": "MITRE", "base_url": "https://d3fend.mitre.org",
        "health_path": "/ontologies/d3fend.owl", "auth_type": "none",
        "license": "MITRE D3FEND Terms of Use",
        "supported_operations": [{"name": "ontology", "method": "GET", "path": "/ontologies/d3fend.owl"}],
        "docs": "https://d3fend.mitre.org/",
    },
    {
        "connector_key": "github_advisory", "name": "GitHub Advisory Database", "connector_type": "data",
        "vendor": "GitHub", "base_url": "https://api.github.com",
        "health_path": "/advisories?per_page=1", "auth_type": "bearer", "license": "CC-BY-4.0",
        "supported_operations": [
            {"name": "advisories", "method": "GET", "path": "/advisories",
             "query_schema": {"per_page": "int", "page": "int"}},
        ],
        "docs": "https://github.com/advisories",
    },
    {
        "connector_key": "msrc", "name": "Microsoft Security Response Center", "connector_type": "data",
        "vendor": "Microsoft", "base_url": "https://api.msrc.microsoft.com",
        "health_path": "/sug/v2.0/en-US/vulnerability", "auth_type": "api_key", "license": "Microsoft Terms",
        "supported_operations": [
            {"name": "vulnerabilities", "method": "GET", "path": "/sug/v2.0/en-US/vulnerability"},
        ],
        "docs": "https://msrc.microsoft.com/update-guide/",
    },
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def ensure_builtin_connectors(db: AsyncSession, organization_id: str) -> int:
    existing = (await db.execute(
        select(ExternalConnector.connector_key).where(ExternalConnector.organization_id == organization_id)
    )).scalars().all()
    created = 0
    for item in BUILTIN_CONNECTORS:
        if item["connector_key"] in existing:
            continue
        db.add(ExternalConnector(
            organization_id=organization_id,
            connector_key=item["connector_key"],
            name=item["name"],
            connector_type=item["connector_type"],
            vendor=item.get("vendor", ""),
            base_url=item.get("base_url", ""),
            health_path=item.get("health_path", ""),
            auth_type=item.get("auth_type", "none"),
            required_permissions=["system.connectors.execute"],
            supported_operations=item.get("supported_operations", []),
            input_schema={"operation": "str", "path_params": "object", "params": "object", "body": "object"},
            output_schema={"items": "list", "raw": "object", "http_status": "int"},
            timeout_seconds=30,
            rate_limit_per_minute=60,
            enabled=False,
            verify_tls=True,
            config={"official_docs": item.get("docs", ""), "license": item.get("license", "")},
        ))
        created += 1
    if created:
        await db.flush()
    return created


async def list_connectors(db: AsyncSession, organization_id: str) -> List[ExternalConnector]:
    return (await db.execute(
        select(ExternalConnector).where(ExternalConnector.organization_id == organization_id)
        .order_by(ExternalConnector.vendor, ExternalConnector.name)
    )).scalars().all()


async def get_connector(db: AsyncSession, organization_id: str, connector_id: str) -> ExternalConnector:
    row = (await db.execute(
        select(ExternalConnector).where(ExternalConnector.id == connector_id,
                                        ExternalConnector.organization_id == organization_id)
    )).scalar_one_or_none()
    if row is None:
        raise not_found("外部连接器")
    return row


async def get_connector_by_key(db: AsyncSession, organization_id: str, key: str) -> ExternalConnector:
    row = (await db.execute(
        select(ExternalConnector).where(ExternalConnector.organization_id == organization_id,
                                        ExternalConnector.connector_key == key)
    )).scalar_one_or_none()
    if row is None:
        raise not_found(f"外部连接器 {key}")
    return row


def connector_dict(row: ExternalConnector, include_secret_ref: bool = True) -> dict:
    return {
        "id": row.id, "connector_key": row.connector_key, "name": row.name,
        "connector_type": row.connector_type, "vendor": row.vendor, "version": row.version,
        "base_url": row.base_url, "health_path": row.health_path,
        "auth_type": row.auth_type,
        "credential_ref": row.credential_ref if include_secret_ref else "",
        "required_permissions": row.required_permissions, "supported_operations": row.supported_operations,
        "input_schema": row.input_schema, "output_schema": row.output_schema,
        "timeout_seconds": row.timeout_seconds, "rate_limit_per_minute": row.rate_limit_per_minute,
        "enabled": row.enabled, "verify_tls": row.verify_tls, "status": row.status,
        "last_health_at": row.last_health_at, "last_success_at": row.last_success_at,
        "last_error": row.last_error, "config": row.config,
    }


async def _credential_headers(db: AsyncSession, organization_id: str,
                              connector: ExternalConnector) -> Dict[str, str]:
    if not connector.credential_ref:
        return {}
    secret = await secret_service.get_secret(db, organization_id, connector.credential_ref)
    if secret is None:
        raise ConnectorError("CONNECTOR_CREDENTIAL_MISSING",
                             f"连接器凭据引用 {connector.credential_ref} 不存在", 503)
    headers: Dict[str, str] = {}
    try:
        parsed = json.loads(secret)
        if isinstance(parsed, dict):
            if connector.auth_type == "basic":
                import base64
                raw = f"{parsed.get('username', '')}:{parsed.get('password', '')}"
                headers["Authorization"] = "Basic " + base64.b64encode(raw.encode()).decode()
            elif connector.auth_type == "api_key":
                headers[str(parsed.get("header", "X-API-Key"))] = str(parsed.get("api_key", ""))
            elif connector.auth_type == "bearer":
                headers["Authorization"] = f"Bearer {parsed.get('token', '')}"
            return headers
    except json.JSONDecodeError:
        pass
    if connector.auth_type == "basic":
        import base64
        headers["Authorization"] = "Basic " + base64.b64encode(secret.encode()).decode()
    elif connector.auth_type == "api_key":
        header = str((connector.config or {}).get("api_key_header", "X-API-Key"))
        headers[header] = secret
    elif connector.auth_type == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    return headers


def _assert_egress(url: str) -> None:
    """阻止连接器访问云元数据、回环与链路本地地址；允许业务内网 SIEM。"""
    host = urlparse(url).hostname or ""
    if not host:
        raise validation_error("连接器 URL 缺少主机名")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ConnectorError("CONNECTOR_DNS_FAILED", f"无法解析连接器主机 {host}", 502) from exc
    blocked = [cidr.strip() for cidr in settings.connector_blocked_cidrs.split(",") if cidr.strip()]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        for cidr in blocked:
            if ip in ipaddress.ip_network(cidr):
                raise validation_error(f"连接器目标 {ip} 命中禁止网段 {cidr}（SSRF/元数据保护）")


def _ensure_url(connector: ExternalConnector, path: str) -> str:
    if connector.connector_type not in ("api", "data"):
        raise validation_error("只有 api/data 连接器允许 HTTP 调用")
    if not connector.base_url:
        raise ConnectorError("CONNECTOR_BASE_URL_MISSING", "连接器未配置 base_url", 503)
    parsed = urlparse(connector.base_url)
    if parsed.scheme not in ("http", "https"):
        raise validation_error("连接器 base_url 必须是 http(s)")
    if path.startswith("http://") or path.startswith("https://") or path.startswith("//"):
        raise validation_error("连接器 operation 不允许绝对 URL，只能使相对路径")
    url = urljoin(connector.base_url.rstrip("/") + "/", path.lstrip("/"))
    _assert_egress(url)
    return url


def _find_operation(connector: ExternalConnector, operation: str) -> dict:
    for item in connector.supported_operations or []:
        if item.get("name") == operation:
            return item
    raise validation_error(f"operation {operation} 未在连接器白名单中登记")


async def _enforce_rate(connector: ExternalConnector) -> None:
    limit = int(connector.rate_limit_per_minute or 0)
    if limit <= 0:
        return
    distributed = await redis_service.consume_rate_limit(f"connector:{connector.id}", limit, 60)
    if not distributed.get("allowed"):
        raise ConnectorError("CONNECTOR_RATE_LIMITED", "连接器调用超过每分钟限额（跨实例）", 429)
    # Redis 未配置或不可用时退化到进程内窗口；此时限速只在单实例生效。
    if distributed.get("degraded"):
        key = connector.id
        now = time.monotonic()
        window = _rate_windows.setdefault(key, [])
        while window and now - window[0] > 60:
            window.pop(0)
        if len(window) >= limit:
            raise ConnectorError("CONNECTOR_RATE_LIMITED", "连接器调用超过每分钟限额", 429)
        window.append(now)


_rate_windows: Dict[str, List[float]] = {}


async def test_health(db: AsyncSession, organization_id: str, connector_id: str) -> dict:
    connector = await get_connector(db, organization_id, connector_id)
    now = _now()
    if connector.connector_type == "process":
        entrypoint = str((connector.config or {}).get("entrypoint", ""))
        path = shutil.which(entrypoint) if entrypoint else None
        connector.status = "healthy" if path else "unavailable"
        connector.last_error = "" if path else f"未找到可执行文件 {entrypoint}"
    elif not connector.base_url:
        connector.status = "unconfigured"
        connector.last_error = "未配置 base_url"
    else:
        try:
            url = _ensure_url(connector, connector.health_path or "/")
            headers = await _credential_headers(db, organization_id, connector)
            async with httpx.AsyncClient(timeout=min(connector.timeout_seconds, 10),
                                         verify=connector.verify_tls, follow_redirects=True) as client:
                resp = await client.get(url, headers=headers)
            connector.status = "healthy" if resp.status_code < 500 else "degraded"
            connector.last_error = "" if resp.status_code < 500 else f"HTTP {resp.status_code}"
        except Exception as exc:  # noqa: BLE001
            connector.status = "offline"
            connector.last_error = f"{exc.__class__.__name__}: {str(exc)[:240]}"
    connector.last_health_at = now
    await db.flush()
    return {"connector_id": connector.id, "status": connector.status,
            "last_error": connector.last_error, "checked_at": now}


async def execute(
    db: AsyncSession,
    principal: dict,
    connector_id: str,
    operation: str,
    path_params: Optional[dict] = None,
    params: Optional[dict] = None,
    body: Optional[dict] = None,
) -> dict:
    connector = await get_connector(db, principal["organization_id"], connector_id)
    if not connector.enabled:
        raise ConnectorError("CONNECTOR_DISABLED", "连接器未启用", 409)
    op = _find_operation(connector, operation)
    await _enforce_rate(connector)
    started = time.perf_counter()
    execution = ConnectorExecution(
        organization_id=principal["organization_id"], connector_id=connector.id,
        operation=operation, request={"path_params": path_params or {}, "params": params or {},
                                      "body": body or {}}, status="running",
        actor_id=principal["user_id"], created_at=_now(),
    )
    db.add(execution)
    await db.flush()
    try:
        if connector.connector_type == "process":
            content, normalized, http_status = await _execute_process(connector, path_params or {},
                                                                      params or {}, body or {})
        else:
            path = str(op.get("path", "/"))
            for key, value in (path_params or {}).items():
                # 路径参数只允许单段标识；禁止 ../、斜杠、查询串或编码绕过。
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", str(value)):
                    raise validation_error(f"路径参数 {key} 非法")
                path = path.replace("{" + str(key) + "}", str(value))
            if ".." in path or path.startswith("//"):
                raise validation_error("连接器路径不允许目录穿越")
            method = str(op.get("method", "GET")).upper()
            if method not in ("GET", "POST"):
                raise validation_error("连接器只允许 GET/POST 只读操作")
            url = _ensure_url(connector, path)
            headers = await _credential_headers(db, principal["organization_id"], connector)
            headers.setdefault("Accept", "application/json")
            async with httpx.AsyncClient(timeout=connector.timeout_seconds,
                                         verify=connector.verify_tls, follow_redirects=True) as client:
                if method == "GET":
                    resp = await client.get(url, headers=headers, params=params or {})
                else:
                    resp = await client.post(url, headers=headers, params=params or {}, json=body or {})
                http_status = resp.status_code
            raw = resp.content[: settings.max_tool_output_bytes]
            content = raw.decode("utf-8", "replace")
            try:
                normalized = _normalize_payload(json.loads(content), connector.connector_key)
            except json.JSONDecodeError:
                normalized = {"text": content[:4000], "content_type": resp.headers.get("content-type", "")}
    except Exception as exc:  # noqa: BLE001
        execution.status = "failed"
        execution.duration_ms = int((time.perf_counter() - started) * 1000)
        execution.error_code = getattr(exc, "code", exc.__class__.__name__)
        execution.error_detail = str(getattr(exc, "message", exc))[:1000]
        await db.flush()
        if isinstance(exc, AppError):
            raise
        raise ConnectorError("CONNECTOR_EXECUTION_FAILED", f"连接器执行失败: {exc.__class__.__name__}") from exc

    execution.status = "success" if 200 <= int(http_status or 0) < 300 else "failed"
    execution.http_status = http_status
    execution.duration_ms = int((time.perf_counter() - started) * 1000)
    execution.response = {"text": content[:20000]}
    execution.normalized = normalized
    execution.error_code = "" if execution.status == "success" else f"HTTP_{http_status}"
    if execution.status == "success":
        connector.last_success_at = _now()
        connector.status = "healthy"
        connector.last_error = ""
    else:
        connector.status = "degraded"
        connector.last_error = execution.error_code
    try:
        evidence = await evidence_service.create_record(
            db, principal,
            {"source_type": "connector", "source_id": connector.id,
             "asset_id": None, "evidence_type": "json",
             "title": f"{connector.name} / {operation}"[:200],
             "metadata": {"connector_key": connector.connector_key, "operation": operation,
                          "http_status": http_status, "duration_ms": execution.duration_ms}},
            content=content.encode("utf-8"),
            file_name=f"connector_{connector.connector_key}_{operation}_{execution.id}.json",
            mime_type="application/json",
        )
        execution.evidence_id = evidence.id
    except Exception as exc:  # noqa: BLE001
        execution.evidence_id = ""
        execution.error_detail = (execution.error_detail + f" evidence:{exc.__class__.__name__}")[:1000]
    await db.flush()
    return {
        "execution_id": execution.id, "connector_id": connector.id,
        "connector_key": connector.connector_key, "operation": operation,
        "status": execution.status, "http_status": http_status,
        "duration_ms": execution.duration_ms, "normalized": normalized,
        "evidence_id": execution.evidence_id, "error_code": execution.error_code,
    }


def _normalize_payload(payload: Any, connector_key: str) -> dict:
    if isinstance(payload, list):
        return {"items": payload[:500], "count": len(payload)}
    if isinstance(payload, dict):
        for key in ("data", "items", "results", "value", "vulnerabilities", "alerts", "objects"):
            value = payload.get(key)
            if isinstance(value, list):
                return {"items": value[:500], "count": len(value), "raw_keys": list(payload.keys())}
        return {"item": payload, "raw_keys": list(payload.keys())}
    return {"value": payload}


async def _execute_process(connector: ExternalConnector, path_params: dict,
                           params: dict, body: dict) -> Tuple[str, dict, int]:
    entrypoint = str((connector.config or {}).get("entrypoint", ""))
    if not entrypoint:
        raise ConnectorError("CONNECTOR_ENTRYPOINT_MISSING", "进程连接器未配置 entrypoint", 503)
    path = shutil.which(entrypoint)
    if not path:
        raise ConnectorError("CONNECTOR_NOT_INSTALLED", f"未找到可执行文件 {entrypoint}", 503)
    payload = json.dumps({"path_params": path_params, "params": params, "body": body},
                         ensure_ascii=False)
    proc = await asyncio.create_subprocess_exec(
        path, "--json-stdin", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(payload.encode("utf-8")), timeout=connector.timeout_seconds)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise ConnectorError("CONNECTOR_TIMEOUT", "进程连接器执行超时", 504)
    text = stdout.decode("utf-8", "replace")[: settings.max_tool_output_bytes]
    if proc.returncode != 0:
        raise ConnectorError("CONNECTOR_PROCESS_FAILED",
                             f"进程连接器退出码 {proc.returncode}: {stderr.decode('utf-8', 'replace')[:200]}", 502)
    try:
        normalized = _normalize_payload(json.loads(text), connector.connector_key)
    except json.JSONDecodeError:
        normalized = {"text": text[:4000]}
    return text, normalized, 200


async def list_executions(db: AsyncSession, organization_id: str, connector_id: Optional[str] = None,
                          limit: int = 100) -> List[ConnectorExecution]:
    stmt = select(ConnectorExecution).where(ConnectorExecution.organization_id == organization_id)
    if connector_id:
        stmt = stmt.where(ConnectorExecution.connector_id == connector_id)
    return (await db.execute(stmt.order_by(ConnectorExecution.created_at.desc())
                             .limit(min(limit, 500)))).scalars().all()
