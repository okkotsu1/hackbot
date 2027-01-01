"""Scope-enforced HTTP session with operation-ID evidence and flag capture."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests

from .config import read_json, utc_now, write_json
from .evidence import EvidenceStore, redact_headers
from .scope import ScopeError, ScopeGuard

DEFAULT_FLAG_REGEX = r"BBCTF\{[^}\s]{2,200}\}"


@dataclass
class ResponseRecord:
    op_id: str
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    request_url: str
    method: str
    elapsed_ms: float
    history: list[dict] = field(default_factory=list)
    error: str | None = None
    set_cookies: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content(self) -> bytes:
        return self.body

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def json(self) -> Any:
        import json

        return json.loads(self.text)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400 and not self.error


class HttpSession:
    def __init__(
        self,
        guard: ScopeGuard,
        store: EvidenceStore,
        target_dir: Path | None = None,
        *,
        timeout: float | None = None,
        verify_tls: bool | None = None,
        default_headers: dict[str, str] | None = None,
    ):
        self.guard = guard
        self.store = store
        self.target_dir = Path(target_dir) if target_dir else store.target_dir
        scope = guard.scope
        self.timeout = float(timeout if timeout is not None else scope.get("timeout", 15))
        self.verify_tls = bool(scope.get("verify_tls", True) if verify_tls is None else verify_tls)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": scope.get("user_agent", "hackbot/1.0 (authorized security testing)"),
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            }
        )
        if default_headers:
            self.session.headers.update(default_headers)
        self.flag_regex = re.compile(scope.get("flag_regex", DEFAULT_FLAG_REGEX))
        self.flags_path = self.target_dir / "findings" / "flags.json"

    # ---- public API -----------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict | None = None,
        data: Any = None,
        json: Any = None,
        content: bytes | str | None = None,
        allow_redirects: bool = True,
        max_redirects: int | None = None,
        tags: list[str] | None = None,
        note: str | None = None,
        parent_id: str | None = None,
        timeout: float | None = None,
    ) -> ResponseRecord:
        method = method.upper()
        req_headers = dict(headers or {})
        if params:
            from urllib.parse import urlencode

            sep = "&" if "?" in url else "?"
            url = url + sep + urlencode(params, doseq=True)
        body: bytes | None = None
        if json is not None:
            import json as _json

            body = _json.dumps(json).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            if isinstance(data, (bytes, bytearray)):
                body = bytes(data)
            elif isinstance(data, str):
                body = data.encode("utf-8")
            else:
                from urllib.parse import urlencode

                body = urlencode(data, doseq=True).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif content is not None:
            body = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        if max_redirects is None:
            max_redirects = int(self.guard.scope.get("max_redirects", 5))
        # First hop is validated here so out-of-scope requests never touch the network.
        self.guard.check(url, method)
        cur_url, cur_method, cur_body = url, method, body
        cur_headers = dict(req_headers)
        history: list[dict] = []
        started = time.perf_counter()
        last_status = 0
        last_headers: dict[str, str] = {}
        last_set_cookies: list[str] = []
        last_body = b""
        last_error: str | None = None
        last_elapsed = 0.0
        final_url = url
        hops = 0
        while True:
            try:
                decision = self.guard.consume(cur_url, cur_method)
            except ScopeError as exc:
                last_error = f"scope blocked: {exc}"
                break
            hop_start = time.perf_counter()
            try:
                resp = self.session.request(
                    cur_method,
                    cur_url,
                    headers=cur_headers,
                    data=cur_body,
                    allow_redirects=False,
                    timeout=timeout or self.timeout,
                    verify=self.verify_tls,
                )
                last_elapsed = (time.perf_counter() - hop_start) * 1000
                last_status = resp.status_code
                last_headers = dict(resp.headers)
                # requests collapses duplicate headers in dict(resp.headers), which loses
                # multiple Set-Cookie values. Keep every Set-Cookie value separately so
                # probes, recon and evidence see all cookies.
                raw_headers = getattr(getattr(resp, "raw", None), "headers", None)
                if raw_headers is not None and hasattr(raw_headers, "getlist"):
                    last_set_cookies = list(raw_headers.getlist("Set-Cookie"))
                elif resp.headers.get("Set-Cookie"):
                    last_set_cookies = [resp.headers.get("Set-Cookie")]
                else:
                    last_set_cookies = []
                last_body = resp.content
                final_url = resp.url
                last_error = None
            except requests.RequestException as exc:
                last_elapsed = (time.perf_counter() - hop_start) * 1000
                last_status, last_headers, last_body = 0, {}, b""
                last_error = f"{type(exc).__name__}: {exc}"
                error_op = self.store.record_http(
                    method=cur_method,
                    url=cur_url,
                    request_headers=cur_headers,
                    request_body=cur_body,
                    status=0,
                    response_headers={},
                    response_set_cookies=[],
                    response_body=b"",
                    elapsed_ms=last_elapsed,
                    final_url=cur_url,
                    redirects=history,
                    tags=(tags or []) + ["error"],
                    note=last_error if not note else f"{note}; {last_error}",
                    parent_id=parent_id,
                    op_id=None,
                    scope_decision=decision,
                )
                return ResponseRecord(
                    error_op["id"], 0, {}, b"", cur_url, url, method, last_elapsed, history, last_error
                )
            location = resp.headers.get("Location") or resp.headers.get("location")
            if allow_redirects and last_status in (301, 302, 303, 307, 308) and location and hops < max_redirects:
                next_url = urljoin(resp.url, location)
                next_method = cur_method
                next_body = cur_body
                if last_status == 303 or (last_status in (301, 302) and cur_method not in ("GET", "HEAD")):
                    next_method, next_body = "GET", None
                hop = {
                    "url": cur_url,
                    "status": last_status,
                    "location": location,
                    "next_url": next_url,
                    "next_method": next_method,
                }
                try:
                    self.guard.check(next_url, next_method)
                except ScopeError as exc:
                    hop["blocked"] = str(exc)
                    history.append(hop)
                    last_error = f"redirect blocked by scope: {exc}"
                    break
                history.append(hop)
                cur_url, cur_method, cur_body = next_url, next_method, next_body
                if next_method == "GET":
                    for h in ("Content-Type", "Content-Length"):
                        cur_headers.pop(h, None)
                hops += 1
                continue
            break
        elapsed_ms = (time.perf_counter() - started) * 1000
        op = self.store.record_http(
            method=method,
            url=url,
            request_headers=req_headers,
            request_body=body,
            status=last_status,
            response_headers=last_headers,
            response_set_cookies=last_set_cookies,
            response_body=last_body,
            elapsed_ms=elapsed_ms,
            final_url=final_url,
            redirects=history,
            tags=tags,
            note=note if not last_error else (f"{note}; {last_error}" if note else last_error),
            parent_id=parent_id,
            scope_decision={"allowed": True, "checked": True},
        )
        self._scan_flags(op["id"], final_url, last_body, last_headers)
        return ResponseRecord(
            op["id"], last_status, last_headers, last_body, final_url, url, method, elapsed_ms, history, last_error,
            last_set_cookies,
        )

    def get(self, url: str, **kw: Any) -> ResponseRecord:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> ResponseRecord:
        return self.request("POST", url, **kw)

    def head(self, url: str, **kw: Any) -> ResponseRecord:
        return self.request("HEAD", url, **kw)

    def replay(self, op_id: str, *, allow_redirects: bool = True) -> ResponseRecord:
        raw = self.store.raw_request(op_id)
        if not raw:
            raise ScopeError(f"no raw request stored for {op_id} (was it recorded by this hackbot?)")
        import base64

        body = base64.b64decode(raw["body_b64"]) if raw.get("body_b64") else None
        headers = dict(raw.get("headers") or {})
        return self.request(
            raw["method"],
            raw["url"],
            headers=headers,
            content=body,
            allow_redirects=allow_redirects,
            tags=["replay"],
            note=f"replay of {op_id}",
            parent_id=op_id,
        )

    # ---- flag capture ---------------------------------------------------
    def _scan_flags(self, op_id: str, url: str, body: bytes, headers: dict[str, str]) -> None:
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            return
        found = set(self.flag_regex.findall(text))
        if not found:
            return
        existing = read_json(self.flags_path, []) or []
        known = {f.get("flag") for f in existing}
        changed = False
        for flag in found:
            if flag in known:
                continue
            item = {"flag": flag, "op_id": op_id, "url": url, "found_at": utc_now()}
            existing.append(item)
            changed = True
            self.store.trace("flag_found", item, op_id=op_id)
            print(f"\n[FLAG] {flag}  (captured in {op_id} from {url})\n")
        if changed:
            write_json(self.flags_path, existing)


def make_session(target_dir: Path, *, insecure: bool = False) -> HttpSession:
    """Build an HttpSession for a target directory."""
    from .scope import ScopeGuard

    scope = read_json(Path(target_dir) / "scope.json")
    if scope is None:
        raise SystemExit(f"scope.json missing in {target_dir}")
    guard = ScopeGuard(scope, state_path=Path(target_dir) / "state.json")
    store = EvidenceStore(Path(target_dir))
    return HttpSession(guard, store, Path(target_dir), verify_tls=(False if insecure else None))
