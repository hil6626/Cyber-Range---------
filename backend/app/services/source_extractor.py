"""源码切片与安全实体抽取（规则引擎 + 可选 LLM）。

规则引擎是真实实现：按语言做正则/结构化解析，抽取路由、参数、危险调用、
鉴权与依赖信息；不生成可执行的攻击载荷或绕过方法。
LLM 模式仅在模型网关可用时启用，输出经结构校验；失败自动回退规则引擎。
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rb", ".php",
    ".xml", ".json", ".gradle", ".mod", ".sum", ".txt", ".yaml", ".yml",
    ".sql", ".kt", ".cs", ".rs",
}
SKIP_DIRS = {".git", "node_modules", "dist", "build", "vendor", "__pycache__", "test", "tests", "docs"}

PATTERNS: List[Tuple[str, str, str]] = [
    ("route", r"(?i)@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)\(([^)]*)\)", "HTTP 路由映射"),
    ("route", r"(?i)\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)", "Web 路由定义"),
    ("param", r"(?i)(?:request\.(?:getParameter|query|args|form)|req\.(?:query|body|params)|@RequestParam|@PathVariable)", "外部可控参数入口"),
    ("sql_concat", r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,120}(?:\+\s*\w+|\$\{|\{\}|%s|f['\"])", "SQL 拼接/格式化"),
    ("command_exec", r"(?i)(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os\.system|subprocess\.|child_process|exec\(|shell_exec|popen\()", "命令执行调用"),
    ("file_upload", r"(?i)(?:MultipartFile|multipart/form-data|request\.files|multer\(|move_uploaded_file)", "文件上传处理"),
    ("deserialization", r"(?i)(?:pickle\.loads|yaml\.load\(|ObjectInputStream|readObject\(|unserialize\()", "反序列化入口"),
    ("ssrf", r"(?i)(?:requests\.(?:get|post)\(|httpx\.(?:get|post)\(|urllib\.request|http\.Get\(|URLConnection|axios\.(?:get|post)\()", "出站请求（SSRF 关注点）"),
    ("template", r"(?i)(?:render_template_string|Template\(|velocity|freemarker|thymeleaf|jinja2\.Template)", "模板渲染"),
    ("authz", r"(?i)(?:permitAll|hasRole|hasAuthority|@PreAuthorize|isAuthenticated|checkPermission)", "鉴权/授权判断"),
    ("secret", r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{6,}", "疑似硬编码凭据"),
    ("upload_path", r"(?i)(?:save\(|write\(|open\()\s*[^;\n]{0,80}(?:filename|file\.name)", "文件落盘路径"),
]

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
FRAMEWORK_HINTS = {
    "pom.xml": "java-maven", "build.gradle": "java-gradle", "package.json": "node",
    "go.mod": "go", "requirements.txt": "python", "composer.json": "php", "Gemfile": "ruby",
}


def iter_source_files(root: Path) -> Iterable[Tuple[Path, str]]:
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part.lower() in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "\x00" in text[:1000]:
            continue
        yield path, text


def detect_language(path: Path) -> str:
    return {
        ".py": "python", ".js": "javascript", ".ts": "typescript", ".tsx": "typescript",
        ".jsx": "javascript", ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php",
        ".xml": "xml", ".json": "json", ".gradle": "groovy", ".mod": "go", ".txt": "text",
        ".yaml": "yaml", ".yml": "yaml", ".sql": "sql", ".kt": "kotlin", ".cs": "csharp",
        ".rs": "rust",
    }.get(path.suffix.lower(), "text")


def chunk_code(text: str, max_chars: int = 3200, step_chars: int = 800) -> List[dict]:
    """按字符窗口滑动切片（约 800 token / 200 token 步长），保留行号。"""
    if not text.strip():
        return []
    lines = text.splitlines(keepends=True)
    chunks: List[dict] = []
    start_line = 0
    line_cursor = 0
    while line_cursor < len(lines):
        buf: List[str] = []
        size = 0
        end_line = line_cursor
        while end_line < len(lines) and size < max_chars:
            buf.append(lines[end_line])
            size += len(lines[end_line])
            end_line += 1
        snippet = "".join(buf)
        if snippet.strip():
            chunks.append({
                "start_line": start_line + 1,
                "end_line": end_line,
                "snippet": snippet,
            })
        if end_line >= len(lines):
            break
        # 前进 step_chars，反推行号
        advanced = 0
        while line_cursor < end_line and advanced < step_chars:
            advanced += len(lines[line_cursor])
            line_cursor += 1
        start_line = line_cursor
    return chunks


def _redact(text: str) -> str:
    text = re.sub(r"(?i)(api[_-]?key|secret|password|token)\s*([:=])\s*['\"][^'\"]{6,}['\"]",
                  r"\1\2'***REDACTED***'", text)
    text = re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}", "***REDACTED_GITHUB_TOKEN***", text)
    return text


def extract_dependencies(path: Path, text: str) -> List[dict]:
    deps: List[dict] = []
    name = path.name
    if name == "package.json":
        try:
            data = json.loads(text)
            for key in ("dependencies", "devDependencies"):
                for pkg, version in (data.get(key) or {}).items():
                    deps.append({"pkg_name": pkg, "version_constraint": str(version), "affected_range": ""})
        except json.JSONDecodeError:
            pass
    elif name == "pom.xml":
        for block in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
            artifact = re.search(r"<artifactId>(.*?)</artifactId>", block)
            version = re.search(r"<version>(.*?)</version>", block)
            if artifact:
                deps.append({"pkg_name": artifact.group(1).strip(),
                             "version_constraint": version.group(1).strip() if version else "",
                             "affected_range": ""})
    elif name == "go.mod":
        for match in re.finditer(r"^\s*([\w./\-]+)\s+(v[\w.\-+]+)", text, re.M):
            deps.append({"pkg_name": match.group(1), "version_constraint": match.group(2), "affected_range": ""})
    elif name == "requirements.txt":
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(r"([A-Za-z0-9_.\-]+)\s*(.*)", line)
            if match:
                deps.append({"pkg_name": match.group(1), "version_constraint": match.group(2).strip(),
                             "affected_range": ""})
    return deps


def extract_entities(text: str) -> List[dict]:
    entities: List[dict] = []
    seen = set()
    for entity_type, pattern, description in PATTERNS:
        for match in re.finditer(pattern, text):
            value = match.group(0)[:300]
            key = (entity_type, value[:80])
            if key in seen:
                continue
            seen.add(key)
            entities.append({
                "name": value[:120],
                "entity_type": entity_type,
                "attributes": {"description": description, "match": value[:200],
                               "line": text[:match.start()].count("\n") + 1},
            })
            if len(entities) >= 80:
                return entities
    return entities


def extract_rule_based(path: Path, text: str, repo_url: str) -> dict:
    text = _redact(text)
    deps = extract_dependencies(path, text)
    entities = extract_entities(text)
    cves = sorted(set(m.group(0).upper() for m in CVE_RE.finditer(text)))[:20]
    entry_points = [e for e in entities if e["entity_type"] in ("route", "param", "file_upload", "deserialization", "ssrf")]
    payload_hints = [{"param": e["name"][:80], "trigger_condition": e["attributes"]["description"]}
                     for e in entities if e["entity_type"] in ("param", "route")][:20]
    scene_tags = sorted({e["entity_type"] for e in entities})
    confidence = min(0.95, 0.25 + 0.05 * len(entities) + 0.1 * len(deps))
    if not entities:
        confidence = 0.1
    return {
        "service_framework": FRAMEWORK_HINTS.get(path.name, detect_language(path)),
        "dependency_list": deps,
        "security_entry_points": entry_points,
        "cve_refs": cves,
        "payload_hints": payload_hints,
        "bypass_logic": [],  # 平台边界：不生成绕过方法
        "verify_idea": "在授权环境内核对版本/配置并进行非侵入式验证" if (entries := entities) else "",
        "scene_tags": scene_tags,
        "confidence": round(confidence, 2),
        "entities": entities,
    }


EXTRACTION_PROMPT = """你是安全源码语义抽取专家，只从代码片段提取安全防御相关实体，输出严格 JSON，禁止解释与编造。
仓库地址：{repo_url}
文件路径：{file_path}
代码片段：
{source_code}
输出字段：snippet_hash、repo_url、file_path、service_framework、dependency_list（pkg_name/version_constraint/affected_range）、
security_entry_points（entry_type/param_name/trigger_condition）、cve_refs、payload_hints、bypass_logic（保持为空）、
verify_idea（仅非侵入式核验思路）、scene_tags、confidence（0~1）。
代码中没有安全相关内容时 security_entry_points 为空且 confidence<0.3。只输出 JSON。"""


async def extract_with_llm(db, organization_id: str, path: Path, text: str, repo_url: str) -> Optional[dict]:
    from app.services import model_gateway
    # 外部模型路径也必须先脱敏：密钥、Token、连接串等不得进入 prompt
    redacted = _redact(text)
    prompt = EXTRACTION_PROMPT.format(repo_url=repo_url, file_path=str(path),
                                      source_code=redacted[:12000])
    try:
        data = await model_gateway.call_json(
            db, organization_id, "source_extraction",
            [{"role": "user", "content": prompt}],
            data_classification="confidential",
        )
        if not isinstance(data, dict) or "confidence" not in data:
            return None
        data.setdefault("dependency_list", [])
        data.setdefault("security_entry_points", [])
        data.setdefault("entities", [])
        return data
    except Exception:  # noqa: BLE001
        return None
