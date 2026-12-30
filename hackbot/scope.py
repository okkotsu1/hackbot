"""Scope guard: allow-list, exclusions, private-IP protection, rate limit and request budget.

Nothing in hackbot sends an HTTP request without passing through ScopeGuard.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import socket
import time
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a request is not permitted by the target scope."""


DEFAULT_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _split_host_port(value: str) -> tuple[str, int | None]:
    value = value.strip().lower()
    if value.startswith("["):  # ipv6 literal
        end = value.find("]")
        host = value[1:end]
        rest = value[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        if port.isdigit():
            return host, int(port)
    return value, None


def _parse_pattern(pattern: str) -> dict:
    """Parse a scope pattern.

    Accepted forms:
      https://example.com            exact scheme/host, any path
      https://example.com/api/       scheme/host + path prefix
      https://*.example.com:8443     wildcard host + port
      example.com                    exact host, any scheme/port
      *.example.com                  subdomains only
      /logout                        path prefix on any in-scope host
      */logout                       fnmatch path on any in-scope host
    """
    raw = pattern.strip()
    if not raw:
        raise ValueError("empty scope pattern")
    if "://" in raw:
        p = urlparse(raw)
        scheme = (p.scheme or "*").lower()
        host = (p.hostname or "").lower()
        port = p.port
        path = p.path or "/"
    elif raw.startswith("/") or raw.startswith("*/"):
        scheme, host, port, path = "*", "*", None, raw
    else:
        scheme = "*"
        path = "/"
        # allow host/path without scheme
        if "/" in raw:
            hostpart, _, pathpart = raw.partition("/")
            path = "/" + pathpart
        else:
            hostpart = raw
        host, port = _split_host_port(hostpart)
    return {"raw": raw, "scheme": scheme, "host": host, "port": port, "path": path}


def _host_matches(pattern_host: str, host: str) -> bool:
    host = host.lower().rstrip(".")
    pattern_host = pattern_host.lower().rstrip(".")
    if pattern_host in ("*", ""):
        return True
    if pattern_host.startswith("*."):
        suffix = pattern_host[1:]  # ".example.com"
        if not host.endswith(suffix):
            return False
        prefix = host[: -len(suffix)]
        # wildcard matches exactly one label (conservative: avoids over-broad scope like a.b.example.com)
        return bool(prefix) and "." not in prefix
    if "*" in pattern_host or "?" in pattern_host:
        return fnmatch.fnmatchcase(host, pattern_host)
    return host == pattern_host


def _path_matches(pattern_path: str, path: str) -> bool:
    if pattern_path in ("", "/", "*", "/*"):
        return True
    if "*" in pattern_path or "?" in pattern_path:
        return fnmatch.fnmatchcase(path, pattern_path) or fnmatch.fnmatchcase(path, pattern_path.rstrip("*") + "*")
    if pattern_path.endswith("/"):
        return path.startswith(pattern_path)
    return path == pattern_path or path.startswith(pattern_path + "/")


class ScopeGuard:
    def __init__(self, scope: dict, state_path=None, resolver=None):
        self.scope = scope
        self.state_path = state_path
        self.resolver = resolver or self._default_resolver
        self.allowPatterns = [_parse_pattern(p) for p in scope.get("in_scope", [])]
        self.denyPatterns = [_parse_pattern(p) for p in scope.get("out_of_scope", [])]
        if not self.allowPatterns:
            raise ScopeError("scope.json has no in_scope entries; refusing all traffic")
        self.allowed_methods = {m.upper() for m in scope.get("allowed_methods", DEFAULT_METHODS)}
        self.allow_private = bool(scope.get("allow_private_ips", False))
        self.max_rps = float(scope.get("max_rps", 2.0) or 0)
        self.max_requests = int(scope.get("max_requests", 2000) or 0)
        self._last_request_at = 0.0
        self._dns_cache: dict[str, list[str] | None] = {}
        self.state = self._load_state()

    # ---- state / budget -------------------------------------------------
    def _load_state(self) -> dict:
        if self.state_path and self.state_path.exists():
            import json

            try:
                return json.loads(self.state_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"counters": {}}

    def _save_state(self) -> None:
        if self.state_path:
            import json

            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(self.state, indent=2) + "\n", encoding="utf-8")

    @property
    def requests_used(self) -> int:
        return int(self.state.get("counters", {}).get("requests", 0))

    def remaining(self) -> int | None:
        if not self.max_requests:
            return None
        return max(0, self.max_requests - self.requests_used)

    # ---- matching -------------------------------------------------------
    def decision(self, url: str, method: str = "GET", resolve: bool = True) -> dict:
        method = method.upper()
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return {"allowed": False, "reason": f"unsupported scheme '{p.scheme}'"}
        host = (p.hostname or "").lower()
        if not host:
            return {"allowed": False, "reason": "missing host"}
        port = p.port or (443 if p.scheme == "https" else 80)
        path = p.path or "/"
        if method not in self.allowed_methods:
            return {
                "allowed": False,
                "reason": f"method {method} is not in allowed_methods {sorted(self.allowed_methods)}",
            }

        def match_entry(entry: dict) -> bool:
            if entry["scheme"] != "*" and entry["scheme"] != p.scheme:
                return False
            if not _host_matches(entry["host"], host):
                return False
            if entry["port"] is not None and entry["port"] != port:
                return False
            if not _path_matches(entry["path"], path):
                return False
            return True

        if not any(match_entry(e) for e in self.allowPatterns):
            return {"allowed": False, "reason": f"{host}{path} is not in scope"}
        for e in self.denyPatterns:
            if match_entry(e):
                return {"allowed": False, "reason": f"matched exclusion '{e['raw']}'"}

        if not self.allow_private and resolve:
            ips = self._resolve(host)
            if ips:
                for ip in ips:
                    if self._is_forbidden_ip(ip):
                        return {
                            "allowed": False,
                            "reason": f"{host} resolves to non-public address {ip} (set allow_private_ips for local labs)",
                        }
        if self.max_requests and self.requests_used >= self.max_requests:
            return {"allowed": False, "reason": f"request budget exhausted ({self.max_requests})"}
        return {"allowed": True, "reason": "in scope", "host": host, "path": path, "method": method}

    def check(self, url: str, method: str = "GET", resolve: bool = True) -> dict:
        d = self.decision(url, method, resolve=resolve)
        if not d["allowed"]:
            raise ScopeError(d["reason"])
        return d

    def is_allowed(self, url: str, method: str = "GET", resolve: bool = True) -> bool:
        return bool(self.decision(url, method, resolve=resolve)["allowed"])

    @staticmethod
    def _is_forbidden_ip(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return True
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        )

    @staticmethod
    def _default_resolver(host: str) -> list[str]:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos})

    def _resolve(self, host: str) -> list[str] | None:
        if host in self._dns_cache:
            return self._dns_cache[host]
        try:
            ips = self.resolver(host)
        except Exception:
            ips = None
        self._dns_cache[host] = ips
        return ips

    # ---- rate limiting / consumption -----------------------------------
    def wait(self) -> None:
        if self.max_rps <= 0:
            return
        min_gap = 1.0 / self.max_rps
        now = time.monotonic()
        wait_for = self._last_request_at + min_gap - now
        if wait_for > 0:
            time.sleep(wait_for)

    def consume(self, url: str, method: str = "GET") -> dict:
        """Check + wait + count one request. Returns the scope decision."""
        d = self.check(url, method)
        self.wait()
        self._last_request_at = time.monotonic()
        counters = self.state.setdefault("counters", {})
        counters["requests"] = int(counters.get("requests", 0)) + 1
        self._save_state()
        return d
