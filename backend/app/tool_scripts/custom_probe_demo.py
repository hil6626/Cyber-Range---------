"""示例自定义工具脚本（受控执行器调用）。

协议：stdin 读取 {"target": {...}, "params": {...}}，stdout 输出 JSON。
仅做只读 HTTP HEAD/GET 探针；不接收任意命令，不访问目标之外的主机。
"""
import json
import sys
import urllib.request


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        print(json.dumps({"summary": "输入不是合法 JSON", "error": "BAD_INPUT"}))
        return 2

    target = payload.get("target", {})
    params = payload.get("params", {})
    host = target.get("host", "")
    port = int(target.get("port", 80))
    scheme = "https" if port in (443, 8443) else "http"
    path = params.get("path", "/")
    if not host:
        print(json.dumps({"summary": "缺少目标主机", "error": "NO_TARGET"}))
        return 2
    if not path.startswith("/"):
        path = "/" + path

    url = f"{scheme}://{host}:{port}{path}"
    method = str(params.get("method", "GET")).upper()
    request = urllib.request.Request(url, method=method, headers={
        "User-Agent": "SecurityPlatform-CustomScript/1.0",
    })
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            result = {
                "summary": f"HTTP {method} {response.status}",
                "url": url,
                "status": response.status,
                "server": response.headers.get("Server", ""),
                "content_type": response.headers.get("Content-Type", ""),
                "headers": dict(response.headers),
            }
    except Exception as exc:  # noqa: BLE001
        result = {"summary": f"请求失败: {exc.__class__.__name__}", "url": url, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
