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
import http.client
import ipaddress
import json
import os
import socket
import ssl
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

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppError, not_found, policy_denied, validation_error
from app.models.ai import RegisteredTool
from app.models.red import Asset, ToolExecution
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
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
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
        "LANG": "C.UTF-8",
    }
    proc = subprocess.run(
        argv, input=stdin_payload, text=True, capture_output=True, timeout=timeout,
        cwd=cwd, env=env, shell=False,
    )
    stdout = (proc.stdout or "")[:max_bytes]
    stderr = (proc.stderr or "")[:max_bytes]
    return proc.returncode, stdout, stderr


async def _run_nuclei(host: str, port: int, params: dict, timeout: int, entrypoint: str) -> ExecutionOutcome:
    binary = entrypoint or "nuclei"
    if not _which(binary):
        return ExecutionOutcome("failed", error_code="TOOL_NOT_INSTALLED",
                                summary=f"未找到 nuclei 可执行文件（{binary}）")
    scheme = "https" if port in (443, 8443) else "http"
    target = params.get("url") or f"{scheme}://{host}:{port}"
    argv = [binary, "-u", target, "-jsonl", "-silent", "-timeout", str(max(5, timeout // 3)),
            "-rl", str(params.get("rate_limit", 10)), "-no-interactsh"]
    for template in params.get("template_ids", [])[:20]:
        argv += ["-t", str(template)]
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
    if not _which(binary):
        return ExecutionOutcome("failed", error_code="TOOL_NOT_INSTALLED",
                                summary=f"未找到 ffuf 可执行文件（{binary}）")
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
    argv = [sys.executable, "-I", str(path)]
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


def _which(binary: str) -> Optional[str]:
    from shutil import which
    return which(binary)


async def execute(
    db: AsyncSession,
    principal: dict,
    tool_key: str,
    target: dict,
    params: Optional[dict] = None,
    task_id: Optional[str] = None,
    plan_id: Optional[str] = None,
) -> dict:
    org_id = principal["organization_id"]
    params = params or {}
    timeout = min(int(params.get("timeout") or settings.task_timeout_seconds), 300)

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

    asset = await _resolve_asset(db, org_id, target)
    host = target.get("host") or asset.ip_address or asset.hostname
    port = int(target.get("port") or 443)
    if not 0 < port < 65536:
        raise validation_error("目标端口非法")

    policy = policy_service.evaluate_plan("passive_analysis", f"tool:{tool_key}",
                                          {"non_intrusive_only": True, "tool_key": tool_key})
    if not policy["allowed"]:
        raise policy_denied("；".join(policy["reasons"]))

    operation = "configuration_review" if tool.category == "configuration_review" else "passive_analysis"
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
        if tool_key == "http_header_audit" or tool.kind == "builtin" and tool.config.get("probe") == "http":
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
        "status": outcome.status,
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
