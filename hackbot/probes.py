"""Bounded, low-noise deterministic probes.

Every probe is a lead generator: results are written as observations with
operation IDs and never as confirmed findings.
"""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .analysis.reflect import classify_reflection
from .config import read_json, utc_now, write_json

DEFAULT_SAFE_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]


def _observations_path(target_dir: Path) -> Path:
    return Path(target_dir) / "findings" / "observations.json"


def add_observations(target_dir: Path, items: list[dict]) -> None:
    path = _observations_path(target_dir)
    existing = read_json(path, []) or []
    known = {(o.get("id"), o.get("type")) for o in existing}
    for item in items:
        key = (item.get("id"), item.get("type"))
        if key in known:
            continue
        existing.append(item)
    write_json(path, existing)


def list_observations(target_dir: Path) -> list[dict]:
    return read_json(_observations_path(target_dir), []) or []


def add_query_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[name] = value
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q), ""))


def set_query_param(url: str, name: str, value: str) -> tuple[str, bool, str]:
    """Return (new_url, replaced, original_value)."""
    p = urlparse(url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    found = False
    original = ""
    out = []
    for k, v in pairs:
        if k == name and not found:
            found = True
            original = v
            out.append((k, value))
        else:
            out.append((k, v))
    if not found:
        out.append((name, value))
    new_url = urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(out), ""))
    return new_url, found, original


def _pool_from_recon(target_dir: Path) -> tuple[list[str], list[tuple[str, str, str]]]:
    """Return (urls, (url, param, method) tuples) from recon outputs."""
    urls: list[str] = []
    params: list[tuple[str, str, str]] = []
    smap = read_json(Path(target_dir) / "recon" / "site-map.json", {}) or {}
    for page in smap.get("pages", []):
        u = page.get("url")
        if u and u not in urls:
            urls.append(u)
        for q in page.get("query_params", []) or []:
            params.append((u, q, "GET"))
        for form in page.get("forms", []) or []:
            if form.get("method", "GET").upper() != "GET":
                continue
            action = form.get("action") or u
            for field in form.get("fields", []) or []:
                if field.get("type", "text") in ("password", "hidden", "file", "submit", "button", "checkbox", "radio"):
                    continue
                params.append((action, field.get("name", ""), "GET"))
    for ep in (read_json(Path(target_dir) / "recon" / "endpoints.json", {}) or {}).get("endpoints", []):
        u = ep.get("url")
        if u and u not in urls:
            urls.append(u)
        for q in ep.get("query_params", []) or []:
            params.append((u, q, "GET"))
    return urls, params


def run_reflection_probe(
    session,
    target_dir: Path,
    *,
    urls: list[str] | None = None,
    params: list[tuple[str, str]] | None = None,
    max_tests: int = 15,
    marker_prefix: str = "hbref",
) -> dict:
    """Inject a unique alphanumeric marker into GET parameters and classify reflections.

    Only safe alphanumeric markers are used (no XSS payloads). Results locate
    reflection contexts for manual/validated follow-up.
    """
    target_dir = Path(target_dir)
    if urls is None and params is None:
        urls, recon_params = _pool_from_recon(target_dir)
        params = [(u, p) for u, p, _m in recon_params]
    urls = urls or []
    params = params or []
    observations: list[dict] = []
    results: list[dict] = []
    tests_done = 0
    # 1) existing GET params
    for url, param in params:
        if tests_done >= max_tests:
            break
        marker = f"{marker_prefix}{secrets.token_hex(4)}"
        test_url, replaced, original = set_query_param(url, param, marker)
        rec = session.get(test_url, tags=["probe", "reflect"], note=f"reflection probe param={param}")
        if rec.status == 0:
            continue
        tests_done += 1
        ct = rec.header("Content-Type")
        summary = classify_reflection(rec.text, marker, ct)
        ctxs = [o.get("context") for o in summary.get("occurrences", []) if o.get("escaped_as") == "raw"]
        item = {
            "kind": "reflection",
            "url": url,
            "param": param,
            "marker": marker,
            "op_id": rec.op_id,
            "status": rec.status,
            "found": summary["found"],
            "encoded": summary.get("encoded", False),
            "contexts": sorted(set(ctxs)),
            "summary": summary["summary"],
            "occurrences": summary.get("occurrences", [])[:8],
            "replaced_existing": replaced,
            "original_len": len(original),
        }
        results.append(item)
        if summary["found"]:
            severity = "lead"
            if any(o.get("dangerous_attr") or o.get("context") in ("script_block", "html_comment", "style_block")
                   for o in summary.get("occurrences", []) if o.get("escaped_as") == "raw"):
                severity = "high-lead"
            observations.append({
                "id": rec.op_id,
                "type": "reflection",
                "severity": severity,
                "title": f"Marker reflected via '{param}' in {', '.join(sorted(set(ctxs))) or 'encoded form'}",
                "url": url,
                "param": param,
                "op_id": rec.op_id,
                "detail": {
                    "contexts": sorted(set(ctxs)),
                    "encoded": summary.get("encoded", False),
                    "encoded_as": sorted({o.get("escaped_as") for o in summary.get("occurrences", [])}),
                    "summary": summary["summary"],
                    "limits": "Reflection location only; execution/XSS requires validated follow-up with control.",
                },
                "found_at": utc_now(),
            })
    # 2) discover new reflected params on URLs with no knobs (probe a generic param name)
    knobless = [u for u in urls if not any(pu == u for pu, _ in params)]
    for url in knobless:
        if tests_done >= max_tests:
            break
        # skip likely state-changing paths
        path = urlparse(url).path.lower()
        if any(x in path for x in ("logout", "delete", "remove", "destroy", "reset", "signout", "revoke")):
            continue
        marker = f"{marker_prefix}{secrets.token_hex(4)}"
        test_url = add_query_param(url, "q", marker)
        rec = session.get(test_url, tags=["probe", "reflect"], note="reflection probe new param q")
        if rec.status == 0:
            continue
        tests_done += 1
        summary = classify_reflection(rec.text, marker, rec.header("Content-Type"))
        ctxs = [o.get("context") for o in summary.get("occurrences", []) if o.get("escaped_as") == "raw"]
        results.append({
            "kind": "reflection-new-param",
            "url": url,
            "param": "q",
            "marker": marker,
            "op_id": rec.op_id,
            "status": rec.status,
            "found": summary["found"],
            "encoded": summary.get("encoded", False),
            "contexts": sorted(set(ctxs)),
            "summary": summary["summary"],
            "occurrences": summary.get("occurrences", [])[:8],
        })
        if summary["found"]:
            observations.append({
                "id": rec.op_id,
                "type": "reflection",
                "severity": "lead",
                "title": f"New query param 'q' reflected in {', '.join(sorted(set(ctxs))) or 'encoded form'}",
                "url": url,
                "param": "q",
                "op_id": rec.op_id,
                "detail": {"contexts": sorted(set(ctxs)), "summary": summary["summary"], "new_param": True,
                           "limits": "Reflection location only; validate before reporting."},
                "found_at": utc_now(),
            })

    add_observations(target_dir, observations)
    out = {
        "generated_at": utc_now(),
        "tests": tests_done,
        "reflections": sum(1 for r in results if r.get("found")),
        "results": results,
        "limits": "Alphanumeric markers only. No payload/execution test was performed.",
    }
    write_json(target_dir / "findings" / "probe-reflect.json", out)
    session.store.record_tool(
        "probe:reflection",
        f"{tests_done} reflection probe(s), {out['reflections']} reflection(s) observed",
        data={"tests": tests_done, "reflections": out["reflections"]},
        artifacts=["findings/probe-reflect.json"],
        tags=["probe", "reflect"],
    )
    return out


def run_headers_probe(session, target_dir: Path, *, urls: list[str] | None = None, max_urls: int = 3) -> dict:
    """Check baseline response headers, cookie flags, CORS reflection and OPTIONS behaviour."""
    target_dir = Path(target_dir)
    scope = read_json(target_dir / "scope.json", {}) or {}
    if urls is None:
        urls = [scope.get("start_url", "")]
    urls = [u for u in urls if u][:max_urls]
    observations: list[dict] = []
    results: list[dict] = []
    for url in urls:
        rec = session.get(url, tags=["probe", "headers"], note="baseline headers")
        if rec.status == 0:
            continue
        hdrs = {k.lower(): v for k, v in rec.headers.items()}
        missing = [h for h in DEFAULT_SAFE_HEADERS if h not in hdrs]
        cookies = []
        cookie_values = getattr(rec, "set_cookies", None)
        if cookie_values is None:
            cookie_values = [v for k, v in rec.headers.items() if k.lower() == "set-cookie"]
        for v in cookie_values:
            low = v.lower()
            samesite_match = re.search(r"samesite=([^;]+)", low)
            cookies.append({
                "name": v.split("=", 1)[0].strip(),
                "secure": "secure" in low,
                "httponly": "httponly" in low,
                "samesite": samesite_match.group(1).strip() if samesite_match else None,
            })
        # CORS reflection check: a single request with a clearly external Origin
        cors = None
        if "OPTIONS" in {m.upper() for m in scope.get("allowed_methods", [])}:
            origin = "https://hackbot-cors-check.example"
            pre = session.request(
                "OPTIONS", url,
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
                tags=["probe", "cors"], note="CORS preflight with benign external origin",
            )
            ph = {k.lower(): v for k, v in pre.headers.items()}
            acao = ph.get("access-control-allow-origin")
            cors = {
                "op_id": pre.op_id,
                "status": pre.status,
                "acao": acao,
                "acac": ph.get("access-control-allow-credentials"),
                "reflects_arbitrary_origin": bool(acao == origin),
                "wildcard": acao == "*",
                "wildcard_with_credentials": bool(acao == "*" and ph.get("access-control-allow-credentials", "").lower() == "true"),
            }
            if cors["reflects_arbitrary_origin"] or cors["wildcard_with_credentials"]:
                severity = "high-lead" if cors["wildcard_with_credentials"] or ph.get("access-control-allow-credentials", "").lower() == "true" else "lead"
                observations.append({
                    "id": pre.op_id,
                    "type": "cors",
                    "severity": severity,
                    "title": f"CORS policy reflects arbitrary origin on {url}",
                    "url": url,
                    "op_id": pre.op_id,
                    "detail": cors,
                    "found_at": utc_now(),
                })
        item = {
            "url": url,
            "op_id": rec.op_id,
            "status": rec.status,
            "server": hdrs.get("server"),
            "powered_by": hdrs.get("x-powered-by"),
            "missing_security_headers": missing,
            "cookies": cookies,
            "cors": cors,
            "interesting": {
                k: hdrs[k] for k in (
                    "content-security-policy", "strict-transport-security", "x-frame-options",
                    "access-control-allow-origin", "x-powered-by", "server", "via", "x-cache",
                    "x-debug", "x-aspnet-version", "x-generator",
                ) if k in hdrs
            },
        }
        results.append(item)
        for c in cookies:
            if c["name"] and not (c["secure"] and c["httponly"]):
                observations.append({
                    "id": rec.op_id,
                    "type": "cookie-flags",
                    "severity": "info",
                    "title": f"Cookie '{c['name']}' missing Secure/HttpOnly on {url}",
                    "url": url,
                    "op_id": rec.op_id,
                    "detail": c,
                    "found_at": utc_now(),
                })
    add_observations(target_dir, observations)
    out = {"generated_at": utc_now(), "results": results, "limits": "Header/cookie observation only; not a verdict."}
    write_json(target_dir / "findings" / "probe-headers.json", out)
    session.store.record_tool(
        "probe:headers",
        f"header/cookie/CORS probe on {len(results)} URL(s); {len(observations)} observation(s)",
        data={"urls": len(results), "observations": len(observations)},
        artifacts=["findings/probe-headers.json"],
        tags=["probe", "headers"],
    )
    return out


def run_all_probes(session, target_dir: Path, *, max_reflect: int = 15) -> dict:
    hdr = run_headers_probe(session, target_dir)
    refl = run_reflection_probe(session, target_dir, max_tests=max_reflect)
    return {"headers": hdr, "reflect": refl}
