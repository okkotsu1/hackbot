"""Low-cost keepalive pings for labs with an idle timeout.

Every ping still goes through the normal scope-guarded HttpSession (rate limit,
request budget, evidence ledger). No LLM calls are involved.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin

from .config import read_json, utc_now
from .scope import ScopeError


def _resolve_keepalive_url(start_url: str, value: str | None) -> str:
    if not value:
        return start_url
    if value.startswith("http://") or value.startswith("https://"):
        return value
    return urljoin(start_url.rstrip("/") + "/", value.lstrip("/"))


def run_keepalive(
    session,
    target_dir: Path,
    *,
    url: str | None = None,
    interval: float = 300.0,
    duration_minutes: float | None = None,
    max_pings: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    on_ping: Callable[[dict], None] | None = None,
) -> dict:
    """Send periodic GET requests through the scope guard until stopped."""
    target_dir = Path(target_dir)
    scope = read_json(target_dir / "scope.json", {}) or {}
    start_url = scope.get("start_url", "")
    if not start_url:
        raise SystemExit("No start_url in scope.json; cannot build keepalive request")
    target_url = _resolve_keepalive_url(start_url, url)
    interval = max(0.0, float(interval))
    if duration_minutes is not None and duration_minutes <= 0:
        duration_minutes = 0.0
    if max_pings is not None and max_pings < 0:
        max_pings = 0

    started = time.monotonic()
    deadline = started + float(duration_minutes) * 60.0 if duration_minutes is not None else None
    results: list[dict] = []
    stop_reason = "completed"

    try:
        while True:
            if max_pings is not None and len(results) >= max_pings:
                stop_reason = "max_pings"
                break
            if deadline is not None and time.monotonic() >= deadline:
                stop_reason = "duration"
                break
            try:
                rec = session.get(target_url, tags=["keepalive"], note="keepalive ping")
            except ScopeError as exc:
                results.append({"op_id": None, "status": 0, "error": f"scope blocked: {exc}"})
                stop_reason = "scope_blocked"
                break
            item = {
                "op_id": rec.op_id,
                "status": rec.status,
                "error": rec.error,
                "elapsed_ms": round(rec.elapsed_ms, 2),
            }
            results.append(item)
            if on_ping is not None:
                on_ping(item)
            if rec.status == 0 and rec.error and (
                "scope blocked" in rec.error or "request budget exhausted" in rec.error
            ):
                stop_reason = "scope_blocked"
                break
            if max_pings is not None and len(results) >= max_pings:
                stop_reason = "max_pings"
                break
            if deadline is not None and time.monotonic() >= deadline:
                stop_reason = "duration"
                break
            wait = interval
            if deadline is not None:
                wait = min(wait, max(0.0, deadline - time.monotonic()))
            if wait > 0:
                sleep_fn(wait)
    except KeyboardInterrupt:
        stop_reason = "interrupted"

    elapsed = round(time.monotonic() - started, 2)
    summary = {
        "generated_at": utc_now(),
        "url": target_url,
        "pings": len(results),
        "results": results,
        "stop_reason": stop_reason,
        "elapsed_seconds": elapsed,
    }
    session.store.record_tool(
        "keepalive",
        f"keepalive {len(results)} ping(s) to {target_url} ({stop_reason})",
        data={"url": target_url, "pings": len(results), "stop_reason": stop_reason,
              "elapsed_seconds": elapsed},
        tags=["keepalive"],
    )
    return summary
