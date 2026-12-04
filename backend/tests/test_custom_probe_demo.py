import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path


class _TargetHandler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        return


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    destination = ""

    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", type(self).destination)
        self.end_headers()

    def log_message(self, *args):
        return


def test_custom_probe_does_not_follow_redirects():
    _TargetHandler.hits = 0
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    _RedirectHandler.destination = f"http://127.0.0.1:{target.server_port}/redirected"
    redirect = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    redirect_thread = threading.Thread(target=redirect.serve_forever, daemon=True)
    target_thread.start()
    redirect_thread.start()
    try:
        script = Path(__file__).resolve().parents[1] / "app" / "tool_scripts" / "custom_probe_demo.py"
        payload = json.dumps({
            "target": {"host": "127.0.0.1", "port": redirect.server_port},
            "params": {"path": "/"},
        })
        result = subprocess.run(
            [sys.executable, "-X", "utf8", "-s", str(script)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert result.returncode == 0, f"{result.stderr}\n{result.stdout}"
        response = json.loads(result.stdout)
        assert response["status"] == 302
        assert _TargetHandler.hits == 0
    finally:
        redirect.shutdown()
        target.shutdown()
        redirect.server_close()
        target.server_close()
        redirect_thread.join(timeout=2)
        target_thread.join(timeout=2)
