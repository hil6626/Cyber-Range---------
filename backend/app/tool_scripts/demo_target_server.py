"""本地授权演练目标（仅绑定 127.0.0.1）。

用途：为平台端到端联调提供一个真实可达、可观测的 HTTP 服务。
安全边界：
- 仅监听回环地址，不对外暴露；
- 不实现任何业务数据与鉴权，不接收写操作；
- 故意保留部分缺失的安全响应头，用于验证只读审计能力。
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoTarget/1.0"
    sys_version = ""

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            body = json.dumps({"status": "ok", "service": "demo-target"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html><title>Authorized Demo Target</title><h1>demo target</h1></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        # 故意只设置 X-Content-Type-Options，缺失 CSP / X-Frame-Options，供审计验证
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # noqa: A003
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18080), Handler).serve_forever()
