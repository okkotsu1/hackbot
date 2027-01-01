from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        return

    def _send(self, status, body, content_type="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        header_items = headers.items() if isinstance(headers, dict) else (headers or [])
        for k, v in header_items:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        headers = {}
        if origin:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        self._send(204, b"", "text/plain", headers)

    def do_GET(self):
        p = urlparse(self.path)
        qs = parse_qs(p.query)
        q = qs.get("q", [""])[0]
        if p.path == "/":
            body = f"""<!doctype html><html><head><title>Home</title>
<script src="/static/app.js"></script></head><body>
<h1>Home</h1>
<a href="/page2?q=hello">Page 2</a>
<form action="/search" method="get"><input name="q" type="text"><button>Go</button></form>
<script>fetch('/api/inline?x=1');</script>
</body></html>"""
            self._send(200, body, headers=[
                ("Set-Cookie", "sid=abc; Path=/; HttpOnly"),
                ("Set-Cookie", "phpsessid=supersecretphpsess; Path=/; HttpOnly"),
                ("X-Powered-By", "UnitFramework"),
            ])
        elif p.path == "/page2":
            body = f"""<!doctype html><html><head><title>Page2</title></head><body>
<div id="out" data-q="{q}">Result: {q}</div>
<a href="/">Home</a></body></html>"""
            self._send(200, body)
        elif p.path == "/search":
            body = f"<html><body><p>You searched for {q}</p></body></html>"
            self._send(200, body)
        elif p.path == "/static/app.js":
            js = (
                "window.addEventListener('message', function (e) {\n"
                "  document.getElementById('out').innerHTML = e.data;\n"
                "});\n"
                "fetch('/api/users/42');\n"
            )
            self._send(200, js, content_type="application/javascript")
        elif p.path == "/api/data":
            self._send(200, json.dumps({"ok": True, "timestamp": 12345, "value": q}), "application/json")
        elif p.path == "/flag":
            self._send(200, "done BBCTF{test_flag_123} ok", "text/plain")
        elif p.path == "/redirect-in":
            self._send(302, b"", "text/plain", {"Location": "/page2?q=redir"})
        elif p.path == "/redirect-out":
            self._send(302, b"", "text/plain", {"Location": "https://not-in-scope.example/x"})
        elif p.path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /secret-area\n", "text/plain")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self._send(200, json.dumps({"echo": raw.decode("utf-8", "replace"), "auth": self.headers.get("Authorization", "")}), "application/json")


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def make_scope(base_url: str, **overrides) -> dict:
    scope = {
        "target": "test",
        "variant": "bugbounty",
        "program": "unit-test",
        "rules_url": "http://example.invalid/rules",
        "rules_checked_at": "2026-01-01",
        "start_url": base_url + "/",
        "in_scope": [base_url],
        "out_of_scope": ["/logout"],
        "allowed_methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"],
        "max_rps": 0,
        "max_requests": 500,
        "timeout": 5,
        "max_redirects": 5,
        "verify_tls": True,
        "allow_private_ips": True,
        "user_agent": "hackbot-test/1.0",
        "flag_regex": r"BBCTF\{[^}\s]{2,200}\}",
        "accounts": [],
    }
    scope.update(overrides)
    return scope


@pytest.fixture()
def tdir_factory(tmp_path):
    """Create a minimal target workspace (scope, dirs) pointing at a local server."""
    from hackbot.config import write_json
    from hackbot.evidence import EvidenceStore

    def _make(base_url: str, name: str = "test-target", **overrides) -> "Path":
        tdir = tmp_path / name
        for d in ("evidence/ops", "evidence/raw", "findings/candidates", "findings/validation", "recon", "js", "logs", "sessions", "matrix", "report"):
            (tdir / d).mkdir(parents=True, exist_ok=True)
        write_json(tdir / "scope.json", make_scope(base_url, target=name, **overrides))
        write_json(tdir / "state.json", {"target": name, "counters": {}, "history": [], "phase": "init"})
        EvidenceStore(tdir)
        return tdir

    return _make
