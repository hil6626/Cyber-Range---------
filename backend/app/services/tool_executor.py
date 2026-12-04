"""受控工具执行器：真实进程/内置探针执行、资源限制、证据归档与结构化回传。

执行前置（失败关闭）：
1) 全局自动执行总开关与工具启用状态；
2) 目标必须命中授权资产（host/ip 与资产记录一致）且授权范围覆盖操作类型；
3) 策略引擎允许的非侵入式类别；禁止元数据/保留地址；
4) 速率与超时上限。

支持：
- 内置只读探针：HTTP 响应头审计、TCP 端口连通性探测（真实网络请求）；
- 外部二进制：nuclei / ffuf（未安装时明确返回 TOOL_NOT_INSTALLED，不伪造结果）；
- 自定义脚本：注册的 Python 脚本，JSON stdin/stdout，超时与资源约束。
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import ssl
import string
import struct
import subprocess
import sys
import tempfile
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, policy_denied, validation_error
from app.models.ai import RegisteredTool
from app.models.red import Asset, AssetService, ToolExecution
from app.services import authorization_service, evidence_service, policy_service, runtime_config

_rate_lock = asyncio.Lock()
_rate_windows: Dict[str, deque] = defaultdict(deque)


class ToolError(AppError):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(code, message, status_code)


@dataclass
class ExecutionOutcome:
    status: str
    structured: Dict[str, Any] = field(default_factory=dict)
    raw_output: str = ""
    summary: str = ""
    exit_code: Optional[int] = None
    duration_ms: int = 0
    command: str = ""
    error_code: str = ""


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _enforce_rate(host: str, rps: int) -> None:
    if rps <= 0:
        return
    async with _rate_lock:
        window = _rate_windows[host]
        now = time.monotonic()
        while window and now - window[0] > 1.0:
            window.popleft()
        if len(window) >= rps:
            sleep_for = 1.0 - (now - window[0])
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)
        window.append(time.monotonic())


def _blocked_address(host: str) -> Optional[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return "DNS 解析失败"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        for cidr in settings.blocked_target_cidrs:
            if ip in ipaddress.ip_network(cidr):
                return f"目标地址 {ip} 属于禁止网段 {cidr}"
    return None


async def _resolve_asset(db: AsyncSession, org_id: str, target: dict) -> Asset:
    asset = None
    if target.get("asset_id"):
        asset = (await db.execute(
            select(Asset).where(Asset.id == target["asset_id"], Asset.organization_id == org_id)
        )).scalar_one_or_none()
    if asset is None and target.get("host"):
        asset = (await db.execute(
            select(Asset).where(
                Asset.organization_id == org_id,
                (Asset.hostname == target["host"]) | (Asset.ip_address == target["host"]),
            ).limit(1)
        )).scalar_one_or_none()
    if asset is None:
        raise policy_denied("目标不在授权资产白名单内")
    host = target.get("host") or asset.ip_address or asset.hostname
    if host not in (asset.hostname, asset.ip_address):
        raise policy_denied("目标主机与授权资产记录不一致")
    return asset


async def _probe_http(host: str, port: int, params: dict, timeout: int) -> ExecutionOutcome:
    scheme = "https" if port in (443, 8443) or params.get("protocol") == "https" else "http"
    path = params.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    method = (params.get("method") or "GET").upper()
    started = time.perf_counter()

    def _do() -> tuple[int, List[tuple], bytes, dict]:
        context = ssl.create_default_context()
        conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=timeout, context=context) if scheme == "https" else conn_cls(host, port, timeout=timeout)
        try:
            conn.request(method, path, headers={"User-Agent": "SecurityPlatform-AuthorizedProbe/1.0",
                                                "Accept": "*/*"})
            resp = conn.getresponse()
            body = resp.read(8192)
            cert = {}
            if scheme == "https" and isinstance(conn.sock, ssl.SSLSocket):
                try:
                    peer = conn.sock.getpeercert()
                    cert = {"subject": str(peer.get("subject")), "issuer": str(peer.get("issuer")),
                            "notAfter": peer.get("notAfter")}
                except Exception:  # noqa: BLE001
                    cert = {}
            return resp.status, resp.getheaders(), body, cert
        finally:
            conn.close()

    try:
        status, headers, body, cert = await asyncio.to_thread(_do)
    except (socket.timeout, TimeoutError):
        return ExecutionOutcome("timeout", error_code="TOOL_TIMEOUT",
                                summary=f"HTTP 探针超时（{timeout}s）",
                                duration_ms=int((time.perf_counter() - started) * 1000))
    except Exception as exc:  # noqa: BLE001
        return ExecutionOutcome("failed", error_code="TOOL_NETWORK_ERROR",
                                summary=f"HTTP 探针失败: {exc.__class__.__name__}",
                                raw_output=str(exc),
                                duration_ms=int((time.perf_counter() - started) * 1000))

    header_map = {k.lower(): v for k, v in headers}
    findings: List[dict] = []
    if scheme == "https" and "strict-transport-security" not in header_map:
        findings.append({"severity": "medium", "category": "missing_hsts",
                         "detail": "HTTPS 响应缺少 HSTS 头"})
    if "content-security-policy" not in header_map:
        findings.append({"severity": "low", "category": "missing_csp",
                         "detail": "缺少 Content-Security-Policy"})
    if "x-content-type-options" not in header_map:
        findings.append({"severity": "low", "category": "missing_xcto",
                         "detail": "缺少 X-Content-Type-Options"})
    if "x-frame-options" not in header_map and "frame-ancestors" not in header_map.get("content-security-policy", ""):
        findings.append({"severity": "low", "category": "missing_frame_protection",
                         "detail": "缺少点击劫持防护（X-Frame-Options/CSP frame-ancestors）"})
    server = header_map.get("server", "")
    powered = header_map.get("x-powered-by", "")
    if server or powered:
        findings.append({"severity": "info", "category": "version_disclosure",
                         "detail": f"响应暴露服务标识: {server} {powered}".strip()})

    duration = int((time.perf_counter() - started) * 1000)
    structured = {
        "url": f"{scheme}://{host}:{port}{path}",
        "status_code": status,
        "headers": {k: v for k, v in headers},
        "body_preview": body.decode("utf-8", errors="ignore")[:2000],
        "tls": cert,
        "findings": findings,
    }
    return ExecutionOutcome("success", structured=structured,
                            raw_output=json.dumps(structured, ensure_ascii=False, indent=2)[:200000],
                            summary=f"HTTP {status}，{len(findings)} 项配置观察",
                            duration_ms=duration,
                            command=f"HTTP {method} {scheme}://{host}:{port}{path}")


async def _probe_tcp(host: str, default_port: int, params: dict, timeout: int) -> ExecutionOutcome:
    ports = params.get("ports") or [default_port]
    if not isinstance(ports, list) or len(ports) > 32:
        raise validation_error("ports 必须为不超过 32 个端口的数组")
    started = time.perf_counter()
    results = []

    def _check(port: int) -> dict:
        begin = time.perf_counter()
        try:
            with socket.create_connection((host, int(port)), timeout=min(timeout, 5)) as sock:
                sock.settimeout(0.8)
                banner = b""
                try:
                    banner = sock.recv(256)
                except socket.timeout:
                    pass
                return {"port": int(port), "state": "open",
                        "latency_ms": int((time.perf_counter() - begin) * 1000),
                        "banner": banner.decode("utf-8", errors="ignore")[:200]}
        except (socket.timeout, TimeoutError):
            return {"port": int(port), "state": "filtered",
                    "latency_ms": int((time.perf_counter() - begin) * 1000)}
        except OSError as exc:
            return {"port": int(port), "state": "closed", "error": exc.__class__.__name__,
                    "latency_ms": int((time.perf_counter() - begin) * 1000)}

    for port in ports:
        results.append(await asyncio.to_thread(_check, int(port)))
    open_ports = [r["port"] for r in results if r["state"] == "open"]
    structured = {"host": host, "results": results, "open_ports": open_ports}
    return ExecutionOutcome("success", structured=structured,
                            raw_output=json.dumps(structured, ensure_ascii=False, indent=2),
                            summary=f"TCP 探测完成，开放端口: {open_ports or '无'}",
                            duration_ms=int((time.perf_counter() - started) * 1000),
                            command=f"TCP connect {host} ports={ports}")


def _run_process(argv: List[str], timeout: int, stdin_payload: Optional[str] = None,
                 cwd: Optional[str] = None, max_bytes: int = 2 * 1024 * 1024) -> tuple[int, str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": tempfile.gettempdir(),
        "TMP": tempfile.gettempdir(),
        "TEMP": tempfile.gettempdir(),
        "LANG": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    }
    # Windows 二进制需要系统目录与用户缓存路径；缺失会导致网络栈/模板缓存异常挂起
    for key in ("SystemRoot", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    proc = subprocess.run(
        argv, input=stdin_payload, text=True, encoding="utf-8", errors="replace",
        capture_output=True, timeout=timeout,
        cwd=cwd, env=env, shell=False,
    )
    stdout = (proc.stdout or "")[:max_bytes]
    stderr = (proc.stderr or "")[:max_bytes]
    return proc.returncode, stdout, stderr


async def _run_nuclei(host: str, port: int, params: dict, timeout: int, entrypoint: str) -> ExecutionOutcome:
    binary = entrypoint or "nuclei"
    found = _which(binary)
    if not found:
        return ExecutionOutcome("failed", error_code="TOOL_NOT_INSTALLED",
                                summary=f"未找到 nuclei 可执行文件（{binary}）")
    binary = found
    scheme = "https" if port in (443, 8443) else "http"
    target = params.get("url") or f"{scheme}://{host}:{port}"
    argv = [binary, "-u", target, "-jsonl", "-silent", "-no-color", "-disable-update-check",
            "-timeout", str(max(5, timeout // 3)),
            "-rl", str(params.get("rate_limit", 10)), "-no-interactsh"]
    for template in params.get("template_ids", [])[:20]:
        argv += ["-t", str(template)]
    if not params.get("template_ids"):
        default_template = Path(__file__).resolve().parents[2] / "resources" / "nuclei" / "headers.yaml"
        if default_template.is_file():
            argv += ["-t", str(default_template)]
    if params.get("extra_args"):
        raise validation_error("extra_args 已禁用，模板与速率必须通过结构化参数传入")
    started = time.perf_counter()
    try:
        code, stdout, stderr = await asyncio.to_thread(_run_process, argv, timeout)
    except subprocess.TimeoutExpired:
        return ExecutionOutcome("timeout", error_code="TOOL_TIMEOUT", summary="nuclei 执行超时",
                                command=" ".join(argv))
    matches = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
            matches.append({"template_id": row.get("template-id"), "severity": row.get("info", {}).get("severity"),
                            "matched_at": row.get("matched-at"), "extracted_results": row.get("extracted-results", [])})
        except json.JSONDecodeError:
            continue
    structured = {"matches": matches, "stderr_tail": stderr[-2000:]}
    return ExecutionOutcome("success" if code == 0 else "failed", structured=structured,
                            raw_output=stdout + ("\n[stderr]\n" + stderr if stderr else ""),
                            summary=f"nuclei 完成，命中 {len(matches)} 项",
                            exit_code=code, duration_ms=int((time.perf_counter() - started) * 1000),
                            command=" ".join(argv),
                            error_code="" if code == 0 else "TOOL_NONZERO_EXIT")


async def _run_ffuf(host: str, port: int, params: dict, timeout: int, entrypoint: str) -> ExecutionOutcome:
    binary = entrypoint or "ffuf"
    found = _which(binary)
    if not found:
        return ExecutionOutcome("failed", error_code="TOOL_NOT_INSTALLED",
                                summary=f"未找到 ffuf 可执行文件（{binary}）")
    binary = found
    wordlist = params.get("wordlist_path") or ""
    if not wordlist or not Path(wordlist).exists():
        return ExecutionOutcome("failed", error_code="WORDLIST_UNAVAILABLE",
                                summary="未提供可用的字典文件（wordlist_path）")
    scheme = "https" if port in (443, 8443) else "http"
    base = params.get("uri") or f"{scheme}://{host}:{port}/FUZZ"
    with tempfile.TemporaryDirectory(prefix="ffuf_") as tmp:
        out_file = Path(tmp) / "out.json"
        argv = [binary, "-u", base, "-w", wordlist, "-of", "json", "-o", str(out_file),
                "-rate", str(params.get("rate_limit", 10)), "-s"]
        for header in (params.get("headers") or {}).items():
            argv += ["-H", f"{header[0]}: {header[1]}"]
        started = time.perf_counter()
        try:
            code, stdout, stderr = await asyncio.to_thread(_run_process, argv, timeout)
        except subprocess.TimeoutExpired:
            return ExecutionOutcome("timeout", error_code="TOOL_TIMEOUT", summary="ffuf 执行超时",
                                    command=" ".join(argv))
        matches = []
        if out_file.exists():
            try:
                data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore"))
                for item in data.get("results", []):
                    matches.append({"path": item.get("input", {}).get("FUZZ"), "url": item.get("url"),
                                    "status": item.get("status"), "length": item.get("length"),
                                    "words": item.get("words"), "lines": item.get("lines")})
            except json.JSONDecodeError:
                pass
    structured = {"matches": matches, "stderr_tail": stderr[-2000:]}
    return ExecutionOutcome("success" if code == 0 else "failed", structured=structured,
                            raw_output=stdout + ("\n[stderr]\n" + stderr if stderr else ""),
                            summary=f"ffuf 完成，命中 {len(matches)} 条路径",
                            exit_code=code, duration_ms=int((time.perf_counter() - started) * 1000),
                            command=" ".join(argv), error_code="" if code == 0 else "TOOL_NONZERO_EXIT")


async def _run_script(entrypoint: str, target: dict, params: dict, timeout: int) -> ExecutionOutcome:
    if not entrypoint:
        return ExecutionOutcome("failed", error_code="TOOL_CONFIG_INVALID", summary="脚本工具缺少入口路径")
    path = Path(entrypoint)
    if not path.is_absolute():
        path = (Path(__file__).resolve().parents[1] / "tool_scripts" / entrypoint).resolve()
    if not path.exists() or path.suffix.lower() != ".py":
        return ExecutionOutcome("failed", error_code="TOOL_NOT_INSTALLED",
                                summary=f"脚本不存在或类型不允许: {entrypoint}")
    payload = json.dumps({"target": target, "params": params}, ensure_ascii=False)
    argv = [sys.executable, "-X", "utf8", "-s", str(path)]
    started = time.perf_counter()
    try:
        code, stdout, stderr = await asyncio.to_thread(_run_process, argv, timeout, payload,
                                                       str(path.parent), 2 * 1024 * 1024)
    except subprocess.TimeoutExpired:
        return ExecutionOutcome("timeout", error_code="TOOL_TIMEOUT", summary="自定义脚本执行超时",
                                command=f"python {path.name}")
    structured: Dict[str, Any] = {}
    try:
        structured = json.loads(stdout) if stdout.strip() else {}
    except json.JSONDecodeError:
        structured = {"parse_error": True}
    return ExecutionOutcome("success" if code == 0 else "failed", structured=structured,
                            raw_output=stdout + ("\n[stderr]\n" + stderr if stderr else ""),
                            summary=structured.get("summary", f"脚本退出码 {code}"),
                            exit_code=code, duration_ms=int((time.perf_counter() - started) * 1000),
                            command=f"python {path.name}",
                            error_code="" if code == 0 else "TOOL_NONZERO_EXIT")


def _http_call(host: str, port: int, scheme: str, method: str, path: str,
               headers: Optional[dict] = None, timeout: int = 10,
               body: Optional[bytes] = None) -> tuple[int, List[tuple], bytes, str]:
    """单次真实 HTTP 请求；仅返回有限响应体，避免拉取大文件。"""
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    url = f"{scheme}://{authority}:{port}{path}"
    request_headers = httpx.Headers(headers or {})
    if "accept-encoding" not in request_headers:
        request_headers["accept-encoding"] = "identity"

    with httpx.Client(verify=True, follow_redirects=False, trust_env=False, timeout=timeout) as client:
        with client.stream(method, url, headers=request_headers, content=body) as response:
            limit = 1024 * 1024
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) >= limit:
                    break
                data.extend(chunk[:limit - len(data)])
            return (response.status_code, list(response.headers.multi_items()), bytes(data),
                    response.reason_phrase)


def _header_map(headers: List[tuple]) -> Dict[str, str]:
    return {k.lower(): v for k, v in headers}


async def _probe_http_security(host: str, port: int, params: dict, timeout: int) -> ExecutionOutcome:
    """Web 安全与认证属性验证（非破坏性、最多 5 个请求）。

    覆盖：安全响应头、CORS、Cookie 属性、CSRF 表单令牌、未认证访问边界；
    可选参数反射与数据库错误签名（仅记录现象，不提取数据、不构造利用链）。
    """
    scheme = "https" if port in (443, 8443) or params.get("protocol") == "https" else "http"
    path = params.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    profile = params.get("probe_profile") or "web"
    started = time.perf_counter()
    findings: List[dict] = []
    requests: List[dict] = []

    def add(sev: str, category: str, title: str, detail: str, evidence: str = "") -> None:
        findings.append({"severity": sev, "category": category, "title": title,
                         "detail": detail, "evidence": evidence})

    origin = "http://lab.local"
    base_headers = {"User-Agent": "CyberRange-AuthAudit/3.0", "Accept": "*/*"}
    if profile == "web":
        base_headers["Origin"] = origin

    async def call(method: str, req_path: str, extra: Optional[dict] = None) -> tuple[int, Dict[str, str], bytes, List[tuple]]:
        headers = dict(base_headers)
        headers.update(extra or {})
        status, raw_headers, data, _ = await asyncio.to_thread(
            _http_call, host, port, scheme, method, req_path, headers, timeout
        )
        hm = _header_map(raw_headers)
        requests.append({"method": method, "path": req_path, "status": status,
                         "bytes": len(data)})
        return status, hm, data, raw_headers

    try:
        status, headers, body, raw_headers = await call("GET", path)
    except Exception as exc:  # noqa: BLE001
        return ExecutionOutcome("failed", error_code="TOOL_NETWORK_ERROR",
                                summary=f"目标不可达: {exc.__class__.__name__}",
                                raw_output=str(exc), duration_ms=int((time.perf_counter() - started) * 1000))

    if status >= 500:
        add("medium", "availability", "服务端错误响应", f"GET {path} 返回 {status}", str(status))

    # 1) 安全响应头
    required = {
        "content-security-policy": ("medium", "缺少 CSP，XSS 与内容注入缺少第二道防线"),
        "x-content-type-options": ("low", "缺少 X-Content-Type-Options，存在 MIME 嗅探风险"),
        "x-frame-options": ("medium", "缺少 X-Frame-Options / frame-ancestors，存在点击劫持风险"),
        "referrer-policy": ("low", "缺少 Referrer-Policy，可能泄露路径信息"),
    }
    for key, (sev, detail) in required.items():
        if key not in headers:
            add(sev, "headers", f"缺少 {key}", detail)
    if scheme == "https" and "strict-transport-security" not in headers:
        add("medium", "headers", "缺少 HSTS", "HTTPS 站点未声明 Strict-Transport-Security")
    if "server" in headers:
        add("info", "disclosure", "Server 头暴露", f"Server: {headers['server'][:120]}",
            headers["server"][:120])
    for key in ("x-powered-by", "x-aspnet-version"):
        if key in headers:
            add("low", "disclosure", f"{key} 暴露技术栈", headers[key][:120], headers[key][:120])

    # 2) CORS
    if profile == "web":
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            add("high", "cors", "CORS 通配符与凭据同时放开",
                "Access-Control-Allow-Origin: * 且 Allow-Credentials: true", acao)
        elif acao == origin:
            add("medium", "cors", "CORS 反射任意 Origin", f"响应回显 Origin: {origin}", acao)
        elif acao == "*":
            add("low", "cors", "CORS 允许任意来源", "Access-Control-Allow-Origin: *", acao)

    # 3) Cookie 属性
    set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
    for cookie in set_cookies:
        name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()
        missing = []
        if scheme == "https" and "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            sev = "medium" if "HttpOnly" in missing else "low"
            add(sev, "cookie", f"Cookie {name} 属性缺失", "缺少: " + ", ".join(missing), cookie[:160])

    # 4) CSRF：HTML 表单是否有令牌字段
    ctype = headers.get("content-type", "")
    if "text/html" in ctype and profile in ("web", "auth"):
        text = body.decode("utf-8", errors="ignore")
        for form in re.findall(r"<form[^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>", text, re.I | re.S)[:3]:
            if not re.search(r"name=[\"'][^\"']*(csrf|token|authenticity)[^\"']*[\"']", form, re.I):
                add("medium", "csrf", "POST 表单未发现 CSRF 令牌", "表单缺少 csrf/token/authenticity 字段")
                break

    # 5) 未认证访问边界（认证配置检查）
    if profile == "auth":
        for protected in (params.get("protected_paths") or ["/admin"])[:2]:
            if not protected.startswith("/"):
                protected = "/" + protected
            try:
                st, _, _, _ = await call("GET", protected)
            except Exception:
                continue
            if st in (401, 403):
                add("info", "auth", f"未认证访问被拒绝: {protected}", f"HTTP {st}（符合预期）", str(st))
            elif st == 200:
                add("medium", "auth", f"未认证访问返回 200: {protected}",
                    "需人工确认该路径是否应要求身份认证", str(st))
            else:
                add("info", "auth", f"未认证访问返回 {st}: {protected}", "非 200/401/403，需复核", str(st))

    # 6) 可选：参数反射与数据库错误签名（仅现象记录，不做数据提取）
    probe_param = params.get("param_probe")
    if probe_param:
        marker = f"secprobe{random.randint(100000, 999999)}"
        sep = "&" if "?" in path else "?"
        probe_path = f"{path}{sep}{probe_param}={marker}"
        try:
            _, _, reflected_body, _ = await call("GET", probe_path)
            if marker.encode() in reflected_body:
                add("info", "reflection", "参数值被原样反射",
                    f"参数 {probe_param} 的标记值出现在响应体，需人工确认输出编码", marker)
        except Exception:
            pass
        try:
            quote_path = f"{path}{sep}{probe_param}={marker}%27"
            st2, _, err_body, _ = await call("GET", quote_path)
            text2 = err_body.decode("utf-8", errors="ignore").lower()
            signatures = ["sql syntax", "mysql", "sqlite", "postgresql", "ora-0", "unclosed quotation"]
            hit = next((s for s in signatures if s in text2), "")
            if hit:
                add("medium", "input_validation", "数据库错误签名命中",
                    f"单引号请求触发错误信息（{hit}），需人工确认参数化查询", f"HTTP {st2}")
        except Exception:
            pass

    severity_counts: Dict[str, int] = defaultdict(int)
    for f in findings:
        severity_counts[f["severity"]] += 1
    risk = 0
    risk += 20 * severity_counts.get("high", 0)
    risk += 8 * severity_counts.get("medium", 0)
    risk += 3 * severity_counts.get("low", 0)

    structured = {
        "profile": profile,
        "target": {"host": host, "port": port, "scheme": scheme, "path": path},
        "status_code": status,
        "request_count": len(requests),
        "requests": requests,
        "findings": findings,
        "severity_counts": dict(severity_counts),
        "risk_score": min(100, risk),
        "non_destructive": True,
    }
    summary = (f"Web 安全与认证检查完成：{len(findings)} 项发现，"
               f"高危 {severity_counts.get('high', 0)} / 中危 {severity_counts.get('medium', 0)}，"
               f"共 {len(requests)} 个请求")
    return ExecutionOutcome("completed", structured=structured, summary=summary,
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command=f"GET {scheme}://{host}:{port}{path}",
                            duration_ms=int((time.perf_counter() - started) * 1000))


async def _simulate_behavior(host: str, port: int, params: dict, timeout: int) -> ExecutionOutcome:
    """无害行为模拟：DNS 解析、TCP 连接、HTTP GET、临时文件写入并删除。

    只产生可观测遥测（网络/文件/进程），不修改目标系统、不写启动项、不驻留。
    """
    started = time.perf_counter()
    actions = [a for a in (params.get("actions") or ["dns_resolve", "tcp_connect", "http_get", "temp_file"])
               if a in {"dns_resolve", "tcp_connect", "http_get", "temp_file"}]
    if not actions:
        return ExecutionOutcome("failed", error_code="SIM_NO_ACTION",
                                summary="未提供受支持的模拟动作")
    timeline: List[dict] = []
    telemetry: List[dict] = []
    failures = 0

    def record(action: str, result: str, started_at: float, **extra) -> None:
        entry = {"ts": _now().isoformat(), "action": action, "result": result,
                 "duration_ms": int((time.perf_counter() - started_at) * 1000), **extra}
        timeline.append(entry)

    for action in actions:
        t0 = time.perf_counter()
        if action == "dns_resolve":
            try:
                infos = await asyncio.to_thread(socket.getaddrinfo, host, port)
                ips = sorted({i[4][0] for i in infos})
                record(action, "ok", t0, resolved=ips[:4])
                telemetry.append({"source": "dns", "detail": "解析授权目标主机名", "expected_detection": "DNS 查询日志"})
            except Exception as exc:  # noqa: BLE001
                failures += 1
                record(action, f"error:{exc.__class__.__name__}", t0)
        elif action == "tcp_connect":
            try:
                def _conn() -> None:
                    s = socket.create_connection((host, port), timeout=min(timeout, 5))
                    s.close()
                await asyncio.to_thread(_conn)
                record(action, "ok", t0, port=port)
                telemetry.append({"source": "network", "detail": "单次 TCP 连接并立即关闭",
                                  "expected_detection": "网络连接遥测/防火墙日志"})
            except Exception as exc:  # noqa: BLE001
                failures += 1
                record(action, f"error:{exc.__class__.__name__}", t0)
        elif action == "http_get":
            try:
                scheme = "https" if port in (443, 8443) else "http"
                st, _, data, _ = await asyncio.to_thread(
                    _http_call, host, port, scheme, "GET", params.get("path") or "/",
                    {"User-Agent": "CyberRange-BehaviorSim/3.0"}, timeout)
                record(action, "ok", t0, status=st, bytes=len(data))
                telemetry.append({"source": "http", "detail": "单次 GET 请求",
                                  "expected_detection": "HTTP 访问日志/代理日志"})
            except Exception as exc:  # noqa: BLE001
                failures += 1
                record(action, f"error:{exc.__class__.__name__}", t0)
        elif action == "temp_file":
            def _file_op() -> dict:
                fd, p = tempfile.mkstemp(prefix="cyberrange_sim_", suffix=".log")
                os.close(fd)
                payload = f"harmless simulation {random.randint(0, 999999)}\n".encode()
                with open(p, "wb") as fh:
                    fh.write(payload)
                with open(p, "rb") as fh:
                    read_back = fh.read()
                digest = hashlib.sha256(read_back).hexdigest()[:16]
                os.unlink(p)
                return {"bytes": len(payload), "sha256_prefix": digest, "removed": not os.path.exists(p)}
            try:
                detail = await asyncio.to_thread(_file_op)
                record(action, "ok", t0, **detail)
                telemetry.append({"source": "file", "detail": "临时文件创建/读取/删除",
                                  "expected_detection": "文件系统审计日志"})
            except Exception as exc:  # noqa: BLE001
                failures += 1
                record(action, f"error:{exc.__class__.__name__}", t0)

    structured = {
        "target": {"host": host, "port": port},
        "harmless": True,
        "persistence": False,
        "actions": actions,
        "timeline": timeline,
        "telemetry_sources": telemetry,
        "failures": failures,
        "note": "仅产生可观测遥测，不修改目标系统、不建立驻留",
    }
    status = "completed" if failures == 0 else "partial"
    return ExecutionOutcome(status, structured=structured,
                            summary=f"无害行为模拟完成：{len(actions) - failures}/{len(actions)} 个动作成功",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="behavior-sim dns/tcp/http/tempfile",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _c2_simulation(params: dict) -> ExecutionOutcome:
    """本机回环 C2 行为模拟：注册、心跳、任务队列、结果上报与通信时间线。

    仅监听 127.0.0.1 临时端口，会话令牌随机生成，任务只能是预定义无害动作；
    不提供远程 Shell、任意命令下发、外联或持久化。
    """
    import http.server
    import threading
    from urllib.parse import parse_qs

    started = time.perf_counter()
    heartbeats = max(1, min(int(params.get("heartbeat_count") or 3), 6))
    allowed = ["report_status", "write_test_log", "read_virtual_data"]
    requested = [a for a in (params.get("sim_actions") or allowed) if a in allowed] or allowed
    session_token = secrets.token_hex(16)
    client_id = f"sim-client-{secrets.token_hex(4)}"
    state: Dict[str, Any] = {"requests": 0, "bytes": 0, "tasks": [], "results": [],
                             "heartbeat_times": [], "violations": []}
    timeline: List[dict] = []

    def add(kind: str, **extra) -> None:
        timeline.append({"ts": _now().isoformat(), "action": kind, **extra})

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # noqa: D401
            return

        def _send(self, code: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode()
            state["bytes"] += len(body)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                return json.loads(raw.decode() or "{}")
            except Exception:  # noqa: BLE001
                return {}

        def _auth(self) -> bool:
            state["requests"] += 1
            if self.headers.get("X-Sim-Token") != session_token:
                self._send(403, {"error": "invalid_session"})
                return False
            return True

        def do_POST(self):  # noqa: N802
            if not self._auth():
                return
            path = self.path.split("?")[0]
            data = self._read()
            if path == "/register":
                self._send(201, {"session_id": session_token[:8], "client_id": client_id,
                                 "server_time": _now().isoformat(), "allowed_actions": allowed,
                                 "note": "loopback simulation only"})
            elif path == "/heartbeat":
                seq = int(data.get("seq") or 0)
                state["heartbeat_times"].append(time.monotonic())
                queue = []
                if seq == 2 and not state["tasks"]:
                    queue = [{"task_id": f"task-{i+1}", "action": a} for i, a in enumerate(requested)]
                    state["tasks"] = queue
                self._send(200, {"ack": True, "seq": seq, "queue": queue})
            elif path == "/result":
                if data.get("action") not in allowed:
                    state["violations"].append("action_not_allowed")
                    self._send(400, {"error": "action_not_allowed"})
                    return
                state["results"].append({"task_id": data.get("task_id"), "action": data.get("action"),
                                         "status": data.get("status")})
                self._send(200, {"accepted": True})
            else:
                self._send(404, {"error": "not_found"})

        def do_GET(self):  # noqa: N802
            if not self._auth():
                return
            path = self.path.split("?")[0]
            if path == "/tasks":
                query = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                if query.get("client_id", [""])[0] != client_id:
                    self._send(404, {"error": "unknown_client"})
                    return
                self._send(200, {"client_id": client_id, "tasks": state["tasks"]})
            else:
                self._send(404, {"error": "not_found"})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def call(method: str, path: str, payload: Optional[dict] = None) -> tuple:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=min(10, 5))
        body = json.dumps(payload or {}).encode() if method == "POST" else None
        headers = {"X-Sim-Token": session_token, "Content-Type": "application/json"}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        state["bytes"] += len(body or b"") + len(data)
        conn.close()
        return resp.status, json.loads(data.decode() or "{}")

    try:
        status, reg = call("POST", "/register", {"client_id": client_id})
        add("register", status=status, session=reg.get("session_id"))
        for seq in range(1, heartbeats + 1):
            status, hb = call("POST", "/heartbeat", {"seq": seq, "client_id": client_id})
            add("heartbeat", seq=seq, status=status, queue=len(hb.get("queue") or []))
            time.sleep(0.15)
        status, tasks = call("GET", f"/tasks?client_id={client_id}")
        for task in tasks.get("tasks") or []:
            action = task["action"]
            detail: Dict[str, Any] = {}
            if action == "report_status":
                detail = {"status": "healthy", "virtual": True}
            elif action == "write_test_log":
                fd, p = tempfile.mkstemp(prefix="cyberrange_c2sim_", suffix=".log")
                os.close(fd)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("c2 loopback simulation heartbeat\n")
                detail = {"bytes": os.path.getsize(p), "removed": True}
                os.unlink(p)
            elif action == "read_virtual_data":
                detail = {"record": "virtual-lab-record-001", "synthetic": True}
            result = {"task_id": task["task_id"], "action": action, "status": "ok", "detail": detail}
            status, _ = call("POST", "/result", result)
            add("task", task=task["task_id"], action=action, status=status)
    finally:
        server.shutdown()
        server.server_close()

    gaps = [round((state["heartbeat_times"][i + 1] - state["heartbeat_times"][i]) * 1000)
            for i in range(len(state["heartbeat_times"]) - 1)]
    structured = {
        "mode": "loopback-c2-simulation",
        "server": f"127.0.0.1:{port}",
        "client_id": client_id,
        "session": session_token[:8],
        "heartbeats": heartbeats,
        "heartbeat_intervals_ms": gaps,
        "requests": state["requests"],
        "bytes": state["bytes"],
        "tasks": state["tasks"],
        "results": state["results"],
        "violations": state["violations"],
        "timeline": timeline,
        "external_egress": False,
        "remote_shell": False,
        "arbitrary_command": False,
        "persistence": False,
        "note": "仅本机回环模拟注册/心跳/任务队列/结果上报；不连接目标、不下发任意命令",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"C2 回环模拟完成：{heartbeats} 次心跳，{len(state['tasks'])} 个无害任务",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="c2-loopback-simulation",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _analyze_sample(params: dict) -> ExecutionOutcome:
    """样本静态分析：只读文件，不解包执行、不联网、不落地副本。"""
    started = time.perf_counter()
    raw_path = (params.get("sample_path") or "").strip()
    if not raw_path:
        return ExecutionOutcome("failed", error_code="SAMPLE_PATH_REQUIRED",
                                summary="缺少 sample_path（必须位于 storage/samples 下）")
    root = (settings.storage_path / "samples").resolve()
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return ExecutionOutcome("failed", error_code="SAMPLE_PATH_DENIED",
                                summary="样本路径不在 storage/samples 授权目录内")
    if not candidate.is_file():
        return ExecutionOutcome("failed", error_code="SAMPLE_NOT_FOUND",
                                summary=f"样本不存在: {candidate.name}")
    size = candidate.stat().st_size
    if size > settings.max_upload_bytes:
        return ExecutionOutcome("failed", error_code="SAMPLE_TOO_LARGE",
                                summary=f"样本超过 {settings.max_upload_bytes} 字节上限")

    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(candidate, "rb") as fh:
        while True:
            chunk = fh.read(8 * 1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)
    with open(candidate, "rb") as fh:
        head = fh.read(min(size, 1024 * 1024))

    pe: Dict[str, Any] = {}
    file_type = "data"
    if head[:2] == b"MZ":
        file_type = "pe"
        if len(head) >= 0x40:
            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            if 0 < e_lfanew < len(head) - 24 and head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                machine, sections, timestamp = struct.unpack_from("<HHI", head, e_lfanew + 4)
                pe = {"machine": hex(machine), "sections": sections,
                      "timestamp": datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
                      if timestamp else "", "signature": "PE"}
        else:
            pe = {"signature": "MZ", "header_complete": False}
    elif head[:4] == b"\x7fELF":
        file_type = "elf"
    elif head[:3] == b"\xff\xd8\xff":
        file_type = "jpeg"
    elif head[:8] == b"\x89PNG\r\n\x1a\n":
        file_type = "png"
    elif head[:2] == b"PK":
        file_type = "zip"

    strings = re.findall(rb"[ -~]{4,}", head)
    decoded: List[str] = []
    seen = set()
    for s in strings:
        txt = s.decode("ascii", errors="ignore")
        if txt in seen:
            continue
        seen.add(txt)
        decoded.append(txt[:160])
        if len(decoded) >= 40:
            break

    indicators: List[dict] = []
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in head:
        indicators.append({"type": "standard_test_marker", "severity": "info",
                           "detail": "EICAR 标准防病毒测试标记"})
    for kw in ("powershell", "cmd.exe", "/etc/passwd", "http://", "https://", "CreateRemoteThread",
               "VirtualAlloc", "RegSetValue", "schtasks"):
        if kw.lower().encode() in head.lower():
            indicators.append({"type": "string_indicator", "severity": "info",
                               "detail": f"命中字符串: {kw}"})

    structured = {
        "file": {"name": candidate.name, "size": size, "type": file_type,
                 "md5": md5.hexdigest(), "sha256": sha256.hexdigest()},
        "pe": pe,
        "strings_sample": decoded,
        "indicators": indicators,
        "executed": False,
        "network_access": False,
        "yara_available": False,
        "note": "仅静态读取；未执行样本、未联网、未生成可执行载荷",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"静态分析完成：{file_type.upper()} / {size} 字节 / "
                                    f"{len(indicators)} 项指示",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command=f"static-read {candidate.name}",
                            duration_ms=int((time.perf_counter() - started) * 1000))


async def _check_log_integrity(db: AsyncSession, org_id: str) -> ExecutionOutcome:
    """审计日志完整性校验：哈希链 + 锚点比对，用于取证而非清理痕迹。"""
    from app.models.audit import AuditLog, SystemConfig

    started = time.perf_counter()
    rows = (await db.execute(
        select(AuditLog).where(AuditLog.organization_id == org_id)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
    )).scalars().all()
    chain = hashlib.sha256()
    for row in rows:
        canonical = json.dumps({
            "id": row.id, "event_type": row.event_type, "actor_id": row.actor_id or "",
            "resource_type": row.resource_type, "resource_id": row.resource_id or "",
            "result": row.result, "detail": row.detail,
            "created_at": row.created_at.isoformat() if row.created_at else "",
        }, sort_keys=True, ensure_ascii=False, default=str)
        chain.update(canonical.encode("utf-8"))
    current = chain.hexdigest()

    anchor = (await db.execute(
        select(SystemConfig).where(SystemConfig.organization_id == org_id,
                                  SystemConfig.config_key == "audit_integrity_anchor")
    )).scalar_one_or_none()
    previous = {}
    if anchor and anchor.config_value:
        try:
            previous = json.loads(anchor.config_value)
        except json.JSONDecodeError:
            previous = {}

    if not previous:
        anchor = anchor or SystemConfig(organization_id=org_id,
                                        config_key="audit_integrity_anchor",
                                        value_type="json")
        anchor.config_value = json.dumps({"hash": current, "count": len(rows),
                                          "updated_at": _now().isoformat()}, ensure_ascii=False)
        db.add(anchor)
        await db.commit()
        verdict = "baseline_created"
        detail = "首次建立完整性锚点，后续运行将检测篡改"
    elif previous.get("hash") == current and previous.get("count") == len(rows):
        verdict = "match"
        detail = "当前日志哈希链与锚点一致，未发现篡改"
    elif previous.get("count") == len(rows) and previous.get("hash") != current:
        verdict = "mismatch"
        detail = "日志条数一致但哈希不同：疑似内容被修改"
    else:
        verdict = "extended"
        detail = "日志自锚点后新增，按增量重算并更新锚点"
        anchor.config_value = json.dumps({"hash": current, "count": len(rows),
                                          "updated_at": _now().isoformat()}, ensure_ascii=False)
        await db.commit()

    structured = {
        "verdict": verdict,
        "detail": detail,
        "record_count": len(rows),
        "chain_hash": current,
        "anchor": previous,
        "checked_at": _now().isoformat(),
        "scope": "platform audit_logs（本组织）",
        "integrity_model": "逐条规范化 JSON 的顺序 SHA-256 链",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"日志完整性校验：{verdict} / {len(rows)} 条记录",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="audit-chain sha256",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _persistence_audit(params: dict) -> ExecutionOutcome:
    """只读持久化面审计：启动项、计划任务、自启动服务与启动目录。

    仅读取系统配置，不创建、不修改、不删除任何持久化项。
    """
    started = time.perf_counter()
    if os.name != "nt":
        return ExecutionOutcome("failed", error_code="PLATFORM_UNSUPPORTED",
                                summary="持久化审计当前仅支持 Windows 主机")
    import winreg  # 延迟导入，避免非 Windows 环境导入失败

    entries: List[dict] = []
    findings: List[dict] = []
    errors: List[str] = []

    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (WOW6432)"),
    ]
    for hive, path, label in run_keys:
        try:
            with winreg.OpenKey(hive, path) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    entries.append({"source": label, "name": name, "command": str(value)[:300]})
                    i += 1
                    if i > 40:
                        break
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{label}: {exc.__class__.__name__}")

    startup_dirs = [
        Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup",
        Path(os.environ.get("PROGRAMDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup",
    ]
    for folder in startup_dirs:
        if not folder.is_dir():
            continue
        for item in folder.iterdir():
            if item.is_file():
                entries.append({"source": "StartupFolder", "name": item.name,
                                "command": str(item)[:300]})

    # 自启服务：注册表 Start=2（自动）
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as services:
            count = winreg.QueryInfoKey(services)[0]
            for i in range(min(count, 400)):
                try:
                    name = winreg.EnumKey(services, i)
                    with winreg.OpenKey(services, name) as svc:
                        start_type, _ = winreg.QueryValueEx(svc, "Start")
                        if int(start_type) == 2:
                            image, _ = winreg.QueryValueEx(svc, "ImagePath")
                            entries.append({"source": "AutoService", "name": name,
                                            "command": str(image)[:300]})
                except OSError:
                    continue
    except OSError as exc:
        errors.append(f"AutoService: {exc.__class__.__name__}")

    # 计划任务（只读查询）
    try:
        proc = subprocess.run(["schtasks", "/query", "/fo", "csv", "/v"], capture_output=True,
                              timeout=min(int(params.get("timeout") or 20), 30), text=True,
                              encoding="mbcs", errors="ignore")
        lines = (proc.stdout or "").splitlines()
        if lines:
            header = [h.strip('"') for h in lines[0].split(",")]
            idx_name = header.index("TaskName") if "TaskName" in header else 0
            idx_status = header.index("Status") if "Status" in header else None
            idx_cmd = header.index("Task To Run") if "Task To Run" in header else None
            for line in lines[1:60]:
                parts = [p.strip('"') for p in line.split(",")]
                if len(parts) <= idx_name:
                    continue
                entries.append({"source": "ScheduledTask", "name": parts[idx_name],
                                "status": parts[idx_status] if idx_status is not None and len(parts) > idx_status else "",
                                "command": (parts[idx_cmd] if idx_cmd is not None and len(parts) > idx_cmd else "")[:300]})
    except Exception as exc:  # noqa: BLE001
        errors.append(f"ScheduledTask: {exc.__class__.__name__}")

    suspicious = ("powershell", "-enc", "mshta", "wscript", "cscript", "rundll32",
                  "regsvr32", "certutil", "bitsadmin", "\\temp\\", "appdata\\roaming")
    for entry in entries:
        command = (entry.get("command") or "").lower()
        hit = next((s for s in suspicious if s in command), "")
        if hit:
            findings.append({"severity": "medium", "category": "persistence",
                             "title": f"启动项命令含可疑特征: {entry['name']}",
                             "detail": f"{entry['source']} 命中特征 {hit}，需人工确认来源与签名",
                             "evidence": command[:160]})

    structured = {
        "platform": "windows",
        "read_only": True,
        "entries": entries[:80],
        "entry_counts": {
            "registry_run": sum(1 for e in entries if e["source"].startswith("HK")),
            "startup_folder": sum(1 for e in entries if e["source"] == "StartupFolder"),
            "auto_service": sum(1 for e in entries if e["source"] == "AutoService"),
            "scheduled_task": sum(1 for e in entries if e["source"] == "ScheduledTask"),
        },
        "findings": findings,
        "errors": errors,
        "note": "只读枚举；未创建/修改/删除任何启动项、服务或计划任务",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"持久化面审计完成：{len(entries)} 个自启动入口，"
                                    f"{len(findings)} 项可疑特征",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="registry+startup+schtasks read-only",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _network_posture(params: dict) -> ExecutionOutcome:
    """本机网络面基线：监听端口、连接状态聚合与 DNS 解析，只读不抓包。"""
    started = time.perf_counter()
    counts: Dict[str, int] = defaultdict(int)
    listeners: Dict[str, int] = defaultdict(int)
    remote_hosts = set()
    try:
        proc = subprocess.run(["netstat", "-ano"], capture_output=True, timeout=min(int(params.get("timeout") or 20), 30),
                              text=True, encoding="mbcs", errors="ignore")
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if len(parts) < 4 or not parts[0].upper() in ("TCP", "UDP"):
                continue
            proto, local, remote, state = parts[0].upper(), parts[1], parts[2], parts[3]
            counts[state if proto == "TCP" else "UDP"] += 1
            if state.upper() == "LISTENING" and ":" in local:
                listeners[local.rsplit(":", 1)[-1]] += 1
            if remote and remote not in ("0.0.0.0:0", "*:*", "0.0.0.0:0"):
                remote_hosts.add(remote.rsplit(":", 1)[0])
    except Exception as exc:  # noqa: BLE001
        return ExecutionOutcome("failed", error_code="NETSTAT_UNAVAILABLE",
                                summary=f"netstat 不可用: {exc.__class__.__name__}")

    target = params.get("host") or ""
    dns: Dict[str, Any] = {}
    if target:
        try:
            infos = socket.getaddrinfo(target, None)
            dns = {"host": target, "addresses": sorted({i[4][0] for i in infos})[:6]}
        except socket.gaierror:
            dns = {"host": target, "addresses": [], "error": "DNS_FAILED"}

    findings: List[dict] = []
    if len(listeners) > 20:
        findings.append({"severity": "low", "category": "exposure",
                         "title": "监听端口数量偏多", "detail": f"共 {len(listeners)} 个不同监听端口"})
    structured = {
        "read_only": True,
        "connection_states": dict(counts),
        "unique_listening_ports": len(listeners),
        "listening_ports": sorted(listeners.items(), key=lambda kv: -kv[1])[:15],
        "distinct_remote_hosts": len(remote_hosts),
        "dns": dns,
        "findings": findings,
        "note": "仅解析本机 netstat 元数据；不抓包、不还原 payload",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"网络面基线：{sum(counts.values())} 条连接记录，"
                                    f"{len(listeners)} 个监听端口",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="netstat -ano (metadata only)",
                            duration_ms=int((time.perf_counter() - started) * 1000))


SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_password", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]{6,})")),
    ("bearer_token", re.compile(r"(?i)bearer\s+([A-Za-z0-9._-]{20,})")),
    ("api_key", re.compile(r"(?i)(api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9._-]{12,})")),
]
SCAN_EXTENSIONS = {".env", ".json", ".yaml", ".yml", ".ini", ".conf", ".txt", ".py", ".ts", ".js", ".md"}


def _edr_telemetry(params: dict) -> ExecutionOutcome:
    """Windows 原生遥测面只读评估：通道、保留量、近 24h 关键事件 ID 与覆盖缺口。

    只查询事件日志，不修改审计策略、不安装驱动、不采集进程内存。
    """
    started = time.perf_counter()
    if os.name != "nt":
        return ExecutionOutcome("failed", error_code="EDR_PLATFORM_UNSUPPORTED",
                                summary="当前平台不支持 Windows 事件日志评估")
    script = r"""
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Console]::OutputEncoding
$since=(Get-Date).AddHours(-24)
$targets=@(
  @{Name='Security'; Ids=@(4688,4657,5156)},
  @{Name='Microsoft-Windows-Sysmon/Operational'; Ids=@(1,3,11,12,13,14)},
  @{Name='Microsoft-Windows-Windows Defender/Operational'; Ids=@(1116,1117)},
  @{Name='Microsoft-Windows-PowerShell/Operational'; Ids=@(4104)}
)
$out=@()
foreach($t in $targets){
  $row=[ordered]@{name=$t.Name; enabled=$false; records=0; recent=0; ids=@{}; error=$null}
  try{
    $log=Get-WinEvent -ListLog $t.Name -ErrorAction Stop
    $row.enabled=[bool]$log.IsEnabled
    $row.records=[int64]$log.RecordCount
    try{
      $events=Get-WinEvent -FilterHashtable @{LogName=$t.Name; Id=$t.Ids; StartTime=$since} -MaxEvents 200 -ErrorAction Stop
      $row.recent=@($events).Count
      $ids=@{}
      foreach($e in $events){ $k=[string]$e.Id; if($ids.ContainsKey($k)){$ids[$k]=$ids[$k]+1}else{$ids[$k]=1} }
      $row.ids=$ids
    }catch{
      if($_.Exception.Message -notmatch 'No events|没有|未找到'){ $row.error=$_.Exception.Message }
    }
  }catch{ $row.error=$_.Exception.Message }
  $out += [pscustomobject]$row
}
$out | ConvertTo-Json -Depth 5 -Compress
"""
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    try:
        proc = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
                              capture_output=True, timeout=max(20, min(int(params.get("timeout") or 30), 60)),
                              text=True, encoding="utf-8", errors="ignore",
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception as exc:  # noqa: BLE001
        return ExecutionOutcome("failed", error_code="EDR_QUERY_FAILED",
                                summary=f"事件日志查询失败: {exc.__class__.__name__}")
    raw = (proc.stdout or "").strip()
    try:
        rows = json.loads(raw) if raw else []
        if isinstance(rows, dict):
            rows = [rows]
    except Exception:  # noqa: BLE001
        return ExecutionOutcome("failed", error_code="EDR_OUTPUT_INVALID",
                                summary="事件日志查询输出不是合法 JSON",
                                raw_output=(proc.stderr or raw)[:1000])
    channels = []
    for row in rows:
        channels.append({
            "channel": row.get("name"),
            "enabled": bool(row.get("enabled")),
            "records": row.get("records") or 0,
            "recent_24h": row.get("recent") or 0,
            "event_ids": row.get("ids") or {},
            "error": row.get("error"),
        })
    by_name = {c["channel"]: c for c in channels}

    def count(channel: str, ids: List[int]) -> int:
        ids_map = (by_name.get(channel) or {}).get("event_ids") or {}
        return sum(int(ids_map.get(str(i)) or 0) for i in ids)

    coverage = {
        "process_create": max(count("Security", [4688]), count("Microsoft-Windows-Sysmon/Operational", [1])),
        "network_connection": max(count("Security", [5156]), count("Microsoft-Windows-Sysmon/Operational", [3])),
        "file_create": count("Microsoft-Windows-Sysmon/Operational", [11]),
        "registry_change": max(count("Security", [4657]), count("Microsoft-Windows-Sysmon/Operational", [12, 13, 14])),
        "powershell_script": count("Microsoft-Windows-PowerShell/Operational", [4104]),
        "defender_detection": count("Microsoft-Windows-Windows Defender/Operational", [1116, 1117]),
    }
    gaps = [k for k, v in coverage.items() if v == 0]
    structured = {
        "host": socket.gethostname(),
        "window_hours": 24,
        "channels": channels,
        "coverage_counts": coverage,
        "covered": sorted(k for k, v in coverage.items() if v > 0),
        "gaps": gaps,
        "read_only": True,
        "config_changes": False,
        "limitation": "仅评估系统原生事件通道；商业 EDR/终端取证推荐接入 Wazuh 与 Velociraptor，平台不内置商业 EDR 产品",
        "note": "未修改审计策略、未安装驱动、未读取进程内存",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"EDR 原生遥测评估：{len(structured['covered'])}/6 类覆盖，缺口 {len(gaps)}",
                            raw_output=raw[:4000], command="powershell Get-WinEvent",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _credential_hygiene(params: dict) -> ExecutionOutcome:
    """凭据卫生：合成凭据生成、本机密码策略、仓库内明文密钥模式扫描（值脱敏）。"""
    started = time.perf_counter()
    generated: Dict[str, Any] = {}
    if params.get("generate", True):
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        password = "".join(secrets.choice(alphabet) for _ in range(24))
        generated = {
            "synthetic": True,
            "is_real_credential": False,
            "username": f"lab-decoy-{secrets.token_hex(3)}",
            "password": password,
            "token": secrets.token_urlsafe(32),
            "ttl_hours": 24,
            "note": "仅用于授权测试的合成凭据，与任何真实账号无关；到期请销毁",
        }

    policy: Dict[str, Any] = {}
    if os.name == "nt":
        net_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "net.exe"
        cmd_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"
        try:
            proc = subprocess.run([str(cmd_exe), "/c", f"{net_exe} accounts"],
                                  capture_output=True, timeout=10, text=True,
                                  encoding="mbcs", errors="ignore",
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            text = proc.stdout or ""
            if not text.strip():
                text = proc.stderr or ""
            for key, pattern in (("minimum_password_length", r"(?:Minimum password length|最小密码长度).*?:\s*(\d+)"),
                                 ("lockout_threshold", r"(?:Lockout threshold|锁定阈值|锁定阀值).*?:\s*(\d+)"),
                                 ("maximum_password_age", r"(?:Maximum password age|最长使用期限|密码最长使用期限).*?:\s*(\d+)"),
                                 ("password_history", r"(?:Length of password history maintained|密码历史).*?:\s*(\d+)")):
                m = re.search(pattern, text, re.I)
                if m:
                    policy[key] = int(m.group(1))
            if not any(k != "source" for k in policy):
                rows = [ln for ln in text.splitlines() if ":" in ln or "：" in ln]
                slots = {1: "minimum_password_age", 2: "maximum_password_age",
                         3: "minimum_password_length", 4: "password_history",
                         5: "lockout_threshold", 6: "lockout_duration",
                         7: "lockout_observation_window"}
                for idx, key in slots.items():
                    if idx < len(rows):
                        m = re.search(r"[：:]\s*(\d+)", rows[idx])
                        if m:
                            policy[key] = int(m.group(1))
            policy["source"] = "net accounts"
        except Exception as exc:  # noqa: BLE001
            policy = {"error": exc.__class__.__name__}

    hits: List[dict] = []
    root = settings.storage_path
    scanned = 0
    if params.get("scan_storage", True) and root.exists():
        for path in root.rglob("*"):
            if scanned >= 800:
                break
            if not path.is_file() or path.suffix.lower() not in SCAN_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > 3 * 1024 * 1024:
                    continue
            except OSError:
                continue
            scanned += 1
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if len(line) > 400:
                    line = line[:400]
                for name, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        hits.append({"pattern": name, "file": str(path.relative_to(root)),
                                     "line": lineno, "masked": "******"})
                        break
                if len(hits) >= 40:
                    break
            if len(hits) >= 40:
                break

    findings = []
    if hits:
        findings.append({"severity": "medium", "category": "credential_storage",
                         "title": "存储目录存在疑似明文密钥", "detail": f"{len(hits)} 处，值已脱敏"})
    structured = {
        "generated": generated,
        "password_policy": policy,
        "scan": {"root": str(root), "files_scanned": scanned, "hits": hits},
        "findings": findings,
        "real_credentials_accessed": False,
        "note": "不读取浏览器凭据库、不导出 SAM/LSASS、不采集真实会话令牌",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"凭据卫生检查：策略 {len(policy)} 项，"
                                    f"明文命中 {len(hits)} 处",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="synthetic-generate + net accounts + storage-scan",
                            duration_ms=int((time.perf_counter() - started) * 1000))


async def _validate_segments(db: AsyncSession, org_id: str, asset: Asset, params: dict) -> ExecutionOutcome:
    """网络分段有效性验证：对同组授权资产做 TCP 可达性矩阵，不做任何利用。"""
    started = time.perf_counter()
    stmt = select(Asset).where(Asset.organization_id == org_id)
    if asset.group_id:
        stmt = stmt.where(Asset.group_id == asset.group_id)
    assets = (await db.execute(stmt.limit(8))).scalars().all()
    matrix: List[dict] = []
    gaps: List[dict] = []
    max_ports = min(int(params.get("max_ports") or 3), 5)
    timeout = min(int(params.get("connect_timeout") or 2), 5)

    for target in assets:
        if target.id == asset.id:
            continue
        services = (await db.execute(
            select(AssetService).where(AssetService.asset_id == target.id).limit(max_ports)
        )).scalars().all()
        ports = [int(s.port) for s in services if s.port] or [443]
        try:
            await authorization_service.verify_asset(db, org_id, target.id, None, "active_validation")
            authorized = True
            auth_reason = ""
        except AppError as exc:
            authorized = False
            auth_reason = exc.code
        for port in ports[:max_ports]:
            row = {"target_asset": target.name, "target_env": target.environment,
                   "port": port, "authorized": authorized, "reachable": None}
            if not authorized:
                row["note"] = f"授权不足：{auth_reason}"
            else:
                try:
                    await asyncio.to_thread(_tcp_connect_once, target.ip_address or target.hostname, port, timeout)
                    row["reachable"] = True
                except Exception as exc:  # noqa: BLE001
                    row["reachable"] = False
                    row["note"] = exc.__class__.__name__
            matrix.append(row)
            if row["reachable"] and target.environment != asset.environment:
                gaps.append({"severity": "medium", "category": "segmentation",
                             "title": "跨环境可达",
                             "detail": f"{asset.environment} -> {target.environment}:{port} 可达，"
                                       f"需确认分段策略是否符合预期"})

    structured = {
        "source_asset": {"name": asset.name, "environment": asset.environment},
        "assets_evaluated": len(assets) - 1,
        "matrix": matrix,
        "gaps": gaps,
        "non_destructive": True,
        "note": "仅 TCP 连接后立即关闭；未做认证尝试、未投递 payload、未执行横向命令",
    }
    return ExecutionOutcome("completed", structured=structured,
                            summary=f"分段验证：{len(matrix)} 条路径，{len(gaps)} 个跨环境可达点",
                            raw_output=json.dumps(structured, ensure_ascii=False),
                            command="tcp reachability matrix",
                            duration_ms=int((time.perf_counter() - started) * 1000))


def _tcp_connect_once(host: str, port: int, timeout: int) -> None:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.close()


def _which(binary: str) -> Optional[str]:
    from shutil import which
    found = which(binary)
    if found:
        return found
    # 仓库内置工具目录（backend/tools）作为兜底，避免依赖进程 PATH
    bundled = Path(__file__).resolve().parents[2] / "tools" / (binary if os.name != "nt" or binary.endswith(".exe") else f"{binary}.exe")
    return str(bundled) if bundled.is_file() else None


async def execute(
    db: AsyncSession,
    principal: dict,
    tool_key: str,
    target: dict,
    params: Optional[dict] = None,
    task_id: Optional[str] = None,
    plan_id: Optional[str] = None,
    task_type: Optional[str] = None,
) -> dict:
    org_id = principal["organization_id"]
    params = params or {}
    default_timeout = 240 if tool_key == "nuclei" else (120 if tool_key == "ffuf" else settings.task_timeout_seconds)
    timeout = min(int(params.get("timeout") or default_timeout), 300)

    tool = (await db.execute(
        select(RegisteredTool).where(RegisteredTool.organization_id == org_id,
                                     RegisteredTool.tool_key == tool_key)
    )).scalar_one_or_none()
    if tool is None:
        raise not_found("工具")
    if not tool.enabled:
        raise policy_denied("工具已停用")

    runtime = await runtime_config.get_all(db, org_id)
    if not runtime.get("automation_enabled", False):
        raise policy_denied("全局自动执行总开关已关闭，执行被拦截")

    effective_type = task_type or params.get("task_type") or ""
    tool_policy = policy_service.evaluate_tool(tool_key, effective_type)
    if not tool_policy.get("allowed"):
        raise policy_denied("；".join(tool_policy.get("reasons", [])))
    effective_type = effective_type or tool_policy.get("task_type") or ""

    asset = await _resolve_asset(db, org_id, target)
    host = target.get("host") or asset.ip_address or asset.hostname
    port = int(target.get("port") or 443)
    if not 0 < port < 65536:
        raise validation_error("目标端口非法")

    rate = int(params.get("rate_limit") or runtime.get("max_target_rps", settings.max_target_rps))
    exec_constraints = {**params, "rate_limit": rate,
                        "non_destructive": params.get("non_destructive", True),
                        "lab_isolation": params.get("lab_isolation",
                                                    (asset.environment == "lab"))}
    policy = policy_service.evaluate_plan(
        effective_type, f"tool:{tool_key}", exec_constraints,
        stage="execute", approved=True, context={"asset_count": 1},
    )
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    operation = effective_type if effective_type else (
        "configuration_review" if tool.category == "configuration_review" else "passive_analysis")
    await authorization_service.verify_asset(db, org_id, asset.id, None, operation)

    blocked = await asyncio.to_thread(_blocked_address, host)
    if blocked:
        raise policy_denied(blocked)

    await _enforce_rate(host, int(runtime.get("max_target_rps", settings.max_target_rps)))

    execution = ToolExecution(
        organization_id=org_id, task_id=task_id, plan_id=plan_id, tool_key=tool_key,
        target_host=host, target_port=port, status="running", actor_id=principal["user_id"],
    )
    db.add(execution)
    await db.commit()

    try:
        if tool_key == "http_security_audit":
            outcome = await _probe_http_security(host, port, params, timeout)
        elif tool_key == "behavior_simulation":
            outcome = await _simulate_behavior(host, port, params, timeout)
        elif tool_key == "c2_simulation":
            outcome = await asyncio.to_thread(_c2_simulation, params)
        elif tool_key == "edr_telemetry":
            outcome = await asyncio.to_thread(_edr_telemetry, params)
        elif tool_key == "sample_static_analysis":
            outcome = await asyncio.to_thread(_analyze_sample, params)
        elif tool_key == "log_integrity_check":
            outcome = await _check_log_integrity(db, org_id)
        elif tool_key == "persistence_audit":
            outcome = await asyncio.to_thread(_persistence_audit, params)
        elif tool_key == "network_posture":
            outcome = await asyncio.to_thread(_network_posture, {**params, "host": host})
        elif tool_key == "credential_hygiene":
            outcome = await asyncio.to_thread(_credential_hygiene, params)
        elif tool_key == "network_segment_check":
            outcome = await _validate_segments(db, org_id, asset, params)
        elif tool_key == "http_header_audit" or tool.kind == "builtin" and tool.config.get("probe") == "http":
            outcome = await _probe_http(host, port, {**params, "protocol": target.get("protocol")}, timeout)
        elif tool_key == "tcp_port_probe" or tool.kind == "builtin" and tool.config.get("probe") == "tcp":
            outcome = await _probe_tcp(host, port, params, timeout)
        elif tool.kind == "binary" and tool_key == "nuclei":
            outcome = await _run_nuclei(host, port, params, timeout, tool.entrypoint)
        elif tool.kind == "binary" and tool_key == "ffuf":
            outcome = await _run_ffuf(host, port, params, timeout, tool.entrypoint)
        elif tool.kind == "script":
            outcome = await _run_script(tool.entrypoint, {"host": host, "port": port}, params, timeout)
        else:
            outcome = ExecutionOutcome("failed", error_code="TOOL_UNSUPPORTED",
                                       summary="工具类型未实现或未注册执行方式")
    except AppError:
        raise
    except Exception as exc:  # noqa: BLE001
        outcome = ExecutionOutcome("failed", error_code="TOOL_INTERNAL_ERROR",
                                   summary=f"执行器异常: {exc.__class__.__name__}", raw_output=str(exc))

    execution.status = outcome.status
    execution.exit_code = outcome.exit_code
    execution.duration_ms = outcome.duration_ms
    execution.raw_output = outcome.raw_output[: settings.max_tool_output_bytes]
    execution.structured_result = outcome.structured
    execution.error_code = outcome.error_code
    execution.command = outcome.command

    evidence_id = ""
    if outcome.raw_output or outcome.structured:
        evidence = await evidence_service.create_record(
            db, principal,
            {"source_type": tool_key, "source_id": task_id, "asset_id": asset.id,
             "evidence_type": "json", "title": f"{tool.name} @ {host}:{port}",
             "metadata": {"tool_key": tool_key, "status": outcome.status,
                          "command": outcome.command, "error_code": outcome.error_code,
                          "task_id": task_id, "plan_id": plan_id}},
            content=(outcome.raw_output or json.dumps(outcome.structured, ensure_ascii=False)).encode("utf-8"),
            file_name=f"{tool_key}_{int(time.time())}.json",
            mime_type="application/json",
        )
        evidence_id = evidence.id
        execution.evidence_id = evidence_id

    execution.status = outcome.status
    await db.commit()

    return {
        "task_id": task_id,
        "tool_key": tool_key,
        # 任务状态机使用 success/failed；工具执行记录保留 completed 语义
        "status": "success" if outcome.status == "completed" else outcome.status,
        "tool_status": outcome.status,
        "raw_output": outcome.raw_output[:20000],
        "structured_result": outcome.structured,
        "evidence_files": [{"type": "json", "path": evidence_id}] if evidence_id else [],
        "evidence_id": evidence_id,
        "summary": outcome.summary,
        "error_code": outcome.error_code,
        "duration_ms": outcome.duration_ms,
        "command": outcome.command,
        "execution_id": execution.id,
    }
