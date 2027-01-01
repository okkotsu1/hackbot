"""Evidence ledger: every request, tool run and agent decision gets an operation ID.

Layout inside a target workspace:
  evidence/ops/op_001.json      redacted, human-readable record (safe to share after review)
  evidence/ops/INDEX.md         table of operations
  evidence/raw/op_001.body      exact response bytes (private, gitignored)
  evidence/raw/op_001.req.json  exact request (may contain credentials; private, gitignored)
  logs/trace.jsonl              append-only event log (Hackbot rule #1: always keep logs)
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .config import append_jsonl, read_json, utc_now, write_json

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}

OP_ID_RE = re.compile(r"^op_(\d+)$")


def redact_value(value: str, keep: int = 6) -> str:
    if not value:
        return value
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
    return f"<redacted sha256:{digest} len={len(value)}>"


def redact_headers(headers: dict[str, str], extra: set[str] | None = None) -> dict[str, str]:
    extra = {h.lower() for h in (extra or set())}
    out = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADERS or k.lower() in extra:
            out[k] = redact_value(str(v))
        else:
            out[k] = str(v)
    return out


SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)"),
    re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/-]{12,}=*)"),
    re.compile(r"(?i)(\bbasic\s+)([A-Za-z0-9+/]{12,}=*)"),
    re.compile(r"(?i)(cookie\s*[:=]\s*)([^\r\n]{8,})"),
    re.compile(r"(?i)(set-cookie\s*[:=]\s*)([^\r\n]{8,})"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z_\-]{20,})\b"),
    re.compile(r"\b(sk_live_[0-9A-Za-z]{10,})\b"),
]


def scrub_text(text: str) -> str:
    """Best-effort redaction for snippets that may be pasted into reports."""
    out = text
    for pat in SECRET_PATTERNS:
        if pat.groups == 2:
            out = pat.sub(lambda m: m.group(1) + redact_value(m.group(2)), out)
        else:
            out = pat.sub(lambda m: redact_value(m.group(1)), out)
    return out


class EvidenceStore:
    def __init__(self, target_dir: Path):
        self.target_dir = Path(target_dir)
        self.ops_dir = self.target_dir / "evidence" / "ops"
        self.raw_dir = self.target_dir / "evidence" / "raw"
        self.index_path = self.ops_dir / "INDEX.md"
        self.trace_path = self.target_dir / "logs" / "trace.jsonl"
        self.ops_dir.mkdir(parents=True, exist_ok=True)
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        if not self.index_path.exists():
            self.index_path.write_text(
                "# Operation index\n\n"
                "| Op | Time (UTC) | Kind | Action | Target / URL | Status | Note |\n"
                "| --- | --- | --- | --- | --- | --- | --- |\n",
                encoding="utf-8",
            )

    # ---- operation ids --------------------------------------------------
    def _existing_numbers(self) -> list[int]:
        nums = []
        for p in self.ops_dir.glob("op_*.json"):
            m = OP_ID_RE.match(p.stem)
            if m:
                nums.append(int(m.group(1)))
        return nums

    def next_op_id(self) -> str:
        nums = self._existing_numbers()
        n = (max(nums) if nums else 0) + 1
        return f"op_{n:03d}"

    def exists(self, op_id: str) -> bool:
        return (self.ops_dir / f"{op_id}.json").exists()

    def load(self, op_id: str) -> dict | None:
        return read_json(self.ops_dir / f"{op_id}.json")

    def all_ops(self) -> list[dict]:
        ops = []
        for p in sorted(self.ops_dir.glob("op_*.json")):
            try:
                ops.append(json.loads(p.read_text(encoding="utf-8")))
            except Exception:
                continue
        return ops

    # ---- recording ------------------------------------------------------
    def _index_row(self, op: dict) -> None:
        target = op.get("request", {}).get("url") or op.get("action", "")
        if len(str(target)) > 90:
            target = str(target)[:87] + "..."
        status = op.get("response", {}).get("status", "")
        note = (op.get("note") or op.get("tags") or "")
        if isinstance(note, list):
            note = ", ".join(note)
        note = str(note).replace("|", "\\|").replace("\n", " ")[:100]
        row = (
            f"| {op['id']} | {op.get('timestamp', '')} | {op.get('kind', '')} | "
            f"{op.get('action', '')} | {str(target).replace('|', '%7C')} | {status} | {note} |\n"
        )
        with self.index_path.open("a", encoding="utf-8") as fh:
            fh.write(row)

    def trace(self, event: str, detail: Any = None, op_id: str | None = None, **extra: Any) -> None:
        item = {"timestamp": utc_now(), "event": event, "detail": detail, "op_id": op_id}
        item.update(extra)
        append_jsonl(self.trace_path, item)

    def record_tool(
        self,
        action: str,
        summary: str,
        *,
        op_id: str | None = None,
        data: Any = None,
        artifacts: list[str] | None = None,
        tags: list[str] | None = None,
    ) -> dict:
        op_id = op_id or self.next_op_id()
        op = {
            "id": op_id,
            "timestamp": utc_now(),
            "kind": "tool",
            "action": action,
            "summary": summary,
            "data": data,
            "artifacts": artifacts or [],
            "tags": tags or [],
        }
        write_json(self.ops_dir / f"{op_id}.json", op)
        self._index_row(op)
        self.trace("tool", {"action": action, "summary": summary}, op_id=op_id, tags=tags or [])
        return op

    def record_http(
        self,
        *,
        method: str,
        url: str,
        request_headers: dict[str, str],
        request_body: bytes | None,
        status: int,
        response_headers: dict[str, str],
        response_body: bytes,
        response_set_cookies: list[str] | None = None,
        elapsed_ms: float,
        final_url: str,
        redirects: list[dict] | None = None,
        tags: list[str] | None = None,
        note: str | None = None,
        parent_id: str | None = None,
        scope_decision: dict | None = None,
        op_id: str | None = None,
    ) -> dict:
        op_id = op_id or self.next_op_id()
        body_sha = hashlib.sha256(response_body or b"").hexdigest()
        body_path = self.raw_dir / f"{op_id}.body"
        body_path.write_bytes(response_body or b"")
        req_path = self.raw_dir / f"{op_id}.req.json"
        raw_req = {
            "method": method,
            "url": url,
            "headers": request_headers,
            "body_b64": None,
        }
        if request_body is not None:
            import base64

            raw_req["body_b64"] = base64.b64encode(request_body).decode("ascii")
        write_json(req_path, raw_req)
        content_type = response_headers.get("Content-Type", response_headers.get("content-type", ""))
        text_preview = ""
        if "json" in content_type.lower() or "text" in content_type.lower() or not content_type:
            try:
                text_preview = (response_body or b"")[:2000].decode("utf-8", "replace")
            except Exception:
                text_preview = ""
        op = {
            "id": op_id,
            "timestamp": utc_now(),
            "kind": "http",
            "action": f"{method} {url}",
            "parent_id": parent_id,
            "scope": scope_decision,
            "request": {
                "method": method,
                "url": url,
                "headers": redact_headers(request_headers),
                "body_preview": scrub_text((request_body or b"")[:1000].decode("utf-8", "replace")),
                "body_len": len(request_body or b""),
            },
            "response": {
                "status": status,
                "headers": redact_headers(response_headers),
                "set_cookies": [redact_value(str(c)) for c in (response_set_cookies or [])],
                "final_url": final_url,
                "body_file": f"evidence/raw/{op_id}.body",
                "body_len": len(response_body or b""),
                "body_sha256": body_sha,
                "content_type": content_type,
                "preview": scrub_text(text_preview),
            },
            "redirects": redirects or [],
            "elapsed_ms": round(elapsed_ms, 2),
            "tags": tags or [],
            "note": note,
        }
        write_json(self.ops_dir / f"{op_id}.json", op)
        self._index_row(op)
        self.trace(
            "http",
            {"method": method, "url": url, "status": status, "elapsed_ms": round(elapsed_ms, 2)},
            op_id=op_id,
            tags=tags or [],
        )
        return op

    def raw_request(self, op_id: str) -> dict | None:
        return read_json(self.raw_dir / f"{op_id}.req.json")

    def body(self, op_id: str) -> bytes:
        p = self.raw_dir / f"{op_id}.body"
        return p.read_bytes() if p.exists() else b""
