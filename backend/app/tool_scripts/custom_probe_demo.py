"""示例自定义工具脚本（受控执行器调用）。

协议：stdin 读取 {"target": {...}, "params": {...}}，stdout 输出 JSON。
仅做只读 HTTP HEAD/GET 探针；不接收任意命令，不访问目标之外的主机。
"""
import http.client
import json
import sys


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        print(json.dumps({"summary": "输入不是合法 JSON", "error": "BAD_INPUT"}))
        return 2
    if not isinstance(payload, dict):
        print(json.dumps({"summary": "输入格式无效", "error": "BAD_INPUT"}))
        return 2

    target = payload.get("target", {})
    params = payload.get("params", {})
    if not isinstance(target, dict) or not isinstance(params, dict):
        print(json.dumps({"summary": "目标或参数格式无效", "error": "BAD_INPUT"}))
        return 2

    host = str(target.get("host") or "").strip()
    try:
        port = int(target.get("port", 80))
    except (TypeError, ValueError):
        print(json.dumps({"summary": "目标端口无效", "error": "BAD_TARGET"}))
        return 2
    if not host or any(char in host for char in "/?#@\r\n"):
        print(json.dumps({"summary": "目标主机无效", "error": "BAD_TARGET"}))
        return 2
    if not 1 <= port <= 65535:
        print(json.dumps({"summary": "目标端口无效", "error": "BAD_TARGET"}))
        return 2

    scheme = "https" if port in (443, 8443) or params.get("protocol") == "https" else "http"
    path = str(params.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 2048 or any(ord(char) < 32 or ord(char) == 127 for char in path):
        print(json.dumps({"summary": "请求路径无效", "error": "BAD_PATH"}))
        return 2

    method = str(params.get("method", "GET")).upper()
    if method not in {"GET", "HEAD"}:
        print(json.dumps({"summary": "仅允许 GET 或 HEAD", "error": "BAD_METHOD"}))
        return 2

    url = f"{scheme}://{host}:{port}{path}"
    connection_type = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    connection = None
    try:
        connection = connection_type(host, port, timeout=5)
        connection.request(method, path, headers={
            "User-Agent": "SecurityPlatform-CustomScript/1.0",
        })
        response = connection.getresponse()
        result = {
            "summary": f"HTTP {method} {response.status}",
            "url": url,
            "status": response.status,
            "server": response.getheader("Server", ""),
            "content_type": response.getheader("Content-Type", ""),
            "headers": dict(response.getheaders()),
        }
    except (http.client.HTTPException, OSError, ValueError) as exc:
        result = {"summary": f"请求失败: {exc.__class__.__name__}", "url": url, "error": str(exc)}
    finally:
        if connection is not None:
            connection.close()
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
