"""Deterministic web recon: scope-bound crawl, endpoint/form map, fingerprint, saved JS + AST."""
from __future__ import annotations

import re
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup

from .analysis.js_analyzer import analyze_paths, save_js_from_url
from .config import read_json, utc_now, write_json

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".rar",
    ".css", ".map",
)
DANGEROUS_PATH_WORDS = (
    "logout", "signout", "delete", "remove", "destroy", "reset", "revoke", "unsubscribe",
    "deactivate", "disable", "archive", "trash",
)
SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "about:")


def _clean_url(base: str, href: str) -> str | None:
    if not href:
        return None
    href = href.strip()
    if href.startswith("#") or href.lower().startswith(SKIP_SCHEMES):
        return None
    u, _frag = urldefrag(urljoin(base, href))
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    return u


def _looks_static(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_EXTENSIONS)


def _is_state_changing(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(f"/{w}" in path or path.endswith(w) for w in DANGEROUS_PATH_WORDS)


def parse_page(html: str, url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""
    links: list[str] = []
    for a in soup.find_all("a", href=True):
        c = _clean_url(url, a["href"])
        if c and c not in links:
            links.append(c)
    forms = []
    for f in soup.find_all("form"):
        action = _clean_url(url, f.get("action") or url) or url
        method = (f.get("method") or "GET").upper()
        fields = []
        for el in f.find_all(["input", "textarea", "select", "button"]):
            fields.append({
                "tag": el.name,
                "name": el.get("name") or "",
                "type": (el.get("type") or ("textarea" if el.name == "textarea" else "select" if el.name == "select" else "submit")).lower(),
                "value_present": bool(el.get("value")),
                "required": el.has_attr("required"),
            })
        forms.append({"action": action, "method": method, "fields": fields, "enctype": f.get("enctype")})
    scripts = []
    inline_count = 0
    for s in soup.find_all("script"):
        src = s.get("src")
        if src:
            c = _clean_url(url, src)
            if c:
                scripts.append({"src": c, "type": (s.get("type") or "").lower(), "async": s.has_attr("async"), "defer": s.has_attr("defer")})
        elif (s.string or "").strip():
            inline_count += 1
    meta_generator = ""
    mg = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    if mg and mg.get("content"):
        meta_generator = mg["content"]
    return {
        "title": title,
        "links": links,
        "forms": forms,
        "scripts": scripts,
        "inline_script_count": inline_count,
        "meta_generator": meta_generator,
        "has_password_input": bool(soup.find("input", attrs={"type": "password"})),
    }


def _parse_set_cookies(values: list[str]) -> list[dict]:
    """Extract cookie metadata from one or more Set-Cookie header values."""
    cookies: list[dict] = []
    for value in values or []:
        name = str(value).split("=", 1)[0].strip()
        if not name:
            continue
        low = str(value).lower()
        samesite_match = re.search(r"samesite=([^;]+)", low)
        cookies.append({
            "name": name,
            "secure": "secure" in low,
            "httponly": "httponly" in low,
            "samesite": samesite_match.group(1).strip() if samesite_match else None,
        })
    return cookies


def _js_observation_target(obs: dict) -> str | None:
    """Return an AST-observed URL only for URL/path observation types."""
    if obs.get("type") not in ("api_path", "network_url"):
        return None
    detail = obs.get("detail") or {}
    target = detail.get("path") or detail.get("url")
    if isinstance(target, str) and (target.startswith("/") or target.startswith("http")):
        return target
    return None


def _fingerprint(pages: list[dict], header_data: dict) -> dict:
    hints: dict[str, list[str]] = {}
    evidence: dict[str, list[str]] = {}

    def add(key: str, why: str) -> None:
        hints.setdefault(key, [])
        if why not in hints[key]:
            hints[key].append(why)

    def values(key: str) -> list[str]:
        raw = header_data.get(key)
        if not raw:
            return []
        if isinstance(raw, (list, tuple, set)):
            return [str(v) for v in raw if v]
        return [str(raw)]

    for server in values("server"):
        add("server:" + server, "Server header")
    for powered_by in values("powered_by"):
        add("powered-by:" + powered_by, "X-Powered-By header")
    for p in pages:
        for c in p.get("cookies", []) or []:
            n = (c.get("name") or "").lower()
            if n.startswith("phpsess") or n == "phpsessid":
                add("php", "PHP session cookie name")
            if n in ("jsessionid", "connect.sid"):
                add("java-or-node-session", f"session cookie {n}")
            if n.startswith("_rails") or n == "rack.session":
                add("ruby-rails", "Rails session cookie")
            if n.startswith("laravel") or n == "xsrf-token":
                add("php-laravel", "Laravel cookie")
            if n.startswith("django") or n == "csrftoken":
                add("python-django", "Django cookie")
        for s in p.get("scripts", []) or []:
            src = s.get("src", "")
            if "/_next/" in src:
                add("nextjs", f"script {src}")
            if "/_nuxt/" in src:
                add("nuxt", f"script {src}")
            if "react" in src.lower():
                add("react", f"script {src}")
            if "vue" in src.lower():
                add("vue", f"script {src}")
            if "jquery" in src.lower():
                add("jquery", f"script {src}")
            if "angular" in src.lower():
                add("angular", f"script {src}")
        if p.get("meta_generator"):
            add("generator:" + str(p["meta_generator"]), "meta generator")
    return {"generated_at": utc_now(), "hints": hints, "note": "Heuristic fingerprint; verify manually."}


def run_recon(
    session,
    target_dir: Path,
    *,
    start_url: str | None = None,
    max_pages: int = 30,
    max_depth: int = 2,
    max_js: int = 80,
    analyze_js: bool = True,
) -> dict:
    target_dir = Path(target_dir)
    scope = read_json(target_dir / "scope.json", {}) or {}
    start_url = start_url or scope.get("start_url")
    if not start_url:
        raise SystemExit("No start URL in scope.json; pass --start-url")
    out_dir = target_dir / "recon"
    pages_dir = out_dir / "pages"
    pages_dir.mkdir(parents=True, exist_ok=True)
    js_dir = target_dir / "js"
    js_dir.mkdir(parents=True, exist_ok=True)

    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    seen: set[str] = {start_url}
    pages: list[dict] = []
    endpoints: dict[str, dict] = {}
    forms_all: list[dict] = []
    skipped: list[dict] = []
    header_items: list[dict] = []
    origin_hosts: dict[str, int] = {}
    js_records: list[dict] = []
    js_urls_seen: set[str] = set()
    page_index = 0

    def note_endpoint(url: str, source: str, op_id: str | None, method: str | None = None) -> None:
        if _looks_static(url):
            if not any(urlparse(url).path.lower().endswith(e) for e in (".js", ".mjs", ".jsx", ".ts", ".tsx")):
                return
        p = urlparse(url)
        norm = f"{p.scheme}://{p.netloc}{p.path}"
        entry = endpoints.get(norm)
        if not entry:
            entry = {
                "url": norm,
                "path": p.path or "/",
                "query_params": [k for k, _ in parse_qsl(p.query, keep_blank_values=True)],
                "sources": [],
                "methods_observed": [],
                "op_ids": [],
                "api_like": bool(re.search(r"/(api|api-|v\d|graphql|gql|rest|internal|admin|auth|oauth|login|register|signup|upload|files|user|users|account|profile|settings|search|query|webhook|callback|sso|session|token|me|health|debug|metrics)(/|$|\?)", p.path, re.I)),
            }
            endpoints[norm] = entry
        entry["sources"].append(source)
        for q in [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]:
            if q and q not in entry["query_params"]:
                entry["query_params"].append(q)
        if method and method not in entry["methods_observed"]:
            entry["methods_observed"].append(method)
        if op_id and op_id not in entry["op_ids"]:
            entry["op_ids"].append(op_id)

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if _is_state_changing(url):
            skipped.append({"url": url, "reason": "state-changing-looking path; not auto-crawled"})
            continue
        # scope check before touching network
        decision = session.guard.decision(url, "GET", resolve=False)
        if not decision.get("allowed"):
            skipped.append({"url": url, "reason": f"out of scope: {decision.get('reason')}"})
            continue
        rec = session.get(url, tags=["recon", "page"], note=f"crawl depth={depth}")
        if rec.status == 0:
            skipped.append({"url": url, "reason": f"request error: {rec.error}"})
            continue
        if rec.history:
            for hop in rec.history:
                if hop.get("blocked"):
                    skipped.append({"url": hop.get("next_url"), "reason": "redirect blocked: " + str(hop["blocked"])})
        note_endpoint(url, f"crawl:{rec.op_id}", rec.op_id, "GET")
        ct = rec.header("Content-Type").lower()
        if "html" not in ct and "<html" not in rec.text[:500].lower():
            continue
        page_index += 1
        parsed = parse_page(rec.text, url)
        p_host = urlparse(url).netloc.lower()
        origin_hosts[p_host] = origin_hosts.get(p_host, 0) + 1
        (pages_dir / f"page_{page_index:03d}.html").write_text(rec.text, encoding="utf-8")
        cookie_values = getattr(rec, "set_cookies", None)
        if cookie_values is None:
            cookie_values = [rec.headers.get("Set-Cookie")] if rec.headers.get("Set-Cookie") else []
        page_entry = {
            "url": url,
            "depth": depth,
            "op_id": rec.op_id,
            "status": rec.status,
            "saved": f"recon/pages/page_{page_index:03d}.html",
            "title": parsed["title"],
            "query_params": [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)],
            "links": parsed["links"],
            "forms": parsed["forms"],
            "scripts": parsed["scripts"],
            "inline_script_count": parsed["inline_script_count"],
            "meta_generator": parsed["meta_generator"],
            "has_password_input": parsed["has_password_input"],
            "cookies": _parse_set_cookies(cookie_values),
            "content_type": ct,
        }
        pages.append(page_entry)
        header_items.append({"op_id": rec.op_id, "url": url, "headers": dict(rec.headers)})
        for form in parsed["forms"]:
            form["found_on"] = url
            form["op_id"] = rec.op_id
            forms_all.append(form)
            if form["action"]:
                note_endpoint(form["action"], f"form:{rec.op_id}", rec.op_id, form["method"])
        for s in parsed["scripts"]:
            src = s["src"]
            if src not in js_urls_seen:
                js_urls_seen.add(src)
                js_records.append({"url": src, "source": f"page:{rec.op_id}", "type": s.get("type", "")})
            note_endpoint(src, f"script:{rec.op_id}", rec.op_id, "GET")
        for link in parsed["links"]:
            note_endpoint(link, f"link:{rec.op_id}", rec.op_id, "GET")
            if depth >= max_depth or link in seen or len(seen) >= max_pages * 4:
                continue
            if _looks_static(link) or _is_state_changing(link):
                continue
            if not session.guard.decision(link, "GET", resolve=False).get("allowed"):
                if link not in [s["url"] for s in skipped[:50]]:
                    skipped.append({"url": link, "reason": "not in scope (link skipped)"})
                continue
            seen.add(link)
            queue.append((link, depth + 1))

    # well-known files, only if in scope and same origin as start
    start_p = urlparse(start_url)
    origin = f"{start_p.scheme}://{start_p.netloc}"
    for rel in ("/robots.txt", "/sitemap.xml"):
        u = origin + rel
        if session.guard.decision(u, "GET", resolve=False).get("allowed"):
            rec = session.get(u, tags=["recon", "wellknown"], note=f"well-known {rel}")
            if rec.status == 200 and rec.body:
                (out_dir / rel.lstrip("/")).write_bytes(rec.body)
                note_endpoint(u, f"wellknown:{rec.op_id}", rec.op_id, "GET")
                if rel == "/robots.txt":
                    for line in rec.text.splitlines():
                        if line.lower().startswith("disallow:") or line.lower().startswith("allow:"):
                            path = line.split(":", 1)[1].strip()
                            if path and path != "/":
                                note_endpoint(urljoin(origin + "/", path.lstrip("/")), f"robots:{rec.op_id}", rec.op_id, "GET")
                if rel == "/sitemap.xml":
                    for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", rec.text, re.I):
                        note_endpoint(loc, f"sitemap:{rec.op_id}", rec.op_id, "GET")

    # fetch JS assets and analyze with Babel AST
    js_saved: list[dict] = []
    for i, js in enumerate(js_records[:max_js], start=1):
        if not session.guard.decision(js["url"], "GET", resolve=False).get("allowed"):
            js_saved.append({"url": js["url"], "saved": None, "skip_reason": "not in scope"})
            continue
        saved = save_js_from_url(session, js["url"], js_dir, i, tags=["recon", "js"])
        saved["source"] = js.get("source")
        js_saved.append(saved)
        if saved.get("saved"):
            note_endpoint(js["url"], f"js-saved:{saved.get('op_id')}", saved.get("op_id"), "GET")
    # source maps: referenced from saved script or .map guess only if referenced
    maps_saved = []
    for saved in js_saved:
        if not saved.get("saved"):
            continue
        try:
            text_tail = Path(saved["saved"]).read_text(encoding="utf-8", errors="replace")[-5000:]
        except Exception:
            continue
        m = re.search(r"(?://[#@]\s*sourceMappingURL=|\*/[#@]\s*sourceMappingURL=)([^\s*]+)", text_tail)
        if not m:
            continue
        map_url = urljoin(saved["url"], m.group(1).strip())
        if not session.guard.decision(map_url, "GET", resolve=False).get("allowed"):
            continue
        rec = session.get(map_url, tags=["recon", "sourcemap"], note=f"source map for {saved['url']}")
        if rec.status == 200 and rec.body:
            fname = f"map_{len(maps_saved) + 1:03d}_{Path(urlparse(map_url).path).name or 'source.map'}"
            (js_dir / "maps").mkdir(parents=True, exist_ok=True)
            (js_dir / "maps" / fname).write_bytes(rec.body)
            maps_saved.append({"source": saved["url"], "map_url": map_url, "op_id": rec.op_id, "saved": f"js/maps/{fname}"})

    js_report_summary = None
    js_inputs = [Path(s["saved"]) for s in js_saved if s.get("saved")]
    # include saved pages so inline <script> blocks are analyzed by the AST pass too
    js_inputs.extend(sorted(pages_dir.glob("page_*.html")))
    if analyze_js and js_inputs:
        try:
            report = analyze_paths(target_dir, js_inputs, out_dir=target_dir, label="js-report")
            js_report_summary = {
                "status": report.get("status"),
                "summary": report.get("summary"),
                "report_json": "js-report.json",
                "report_md": "js-report.md",
                "gaps": [
                    {"file": f["path"], "status": f["status"], "reason": f.get("reason")}
                    for f in report.get("files", []) if f.get("status") != "checked"
                ],
            }
            # extract API paths from AST report into endpoints
            for obs in report.get("observations", []):
                u = _js_observation_target(obs)
                if u:
                    if u.startswith("http"):
                        target_url = u
                    else:
                        target_url = urljoin(origin + "/", u.lstrip("/"))
                    detail = obs.get("detail") or {}
                    note_endpoint(target_url, f"js-ast:{obs['id']}", None, detail.get("method"))
        except Exception as exc:  # keep recon usable even if analyzer fails
            js_report_summary = {"status": "failed", "error": str(exc)}

    servers: list[str] = []
    powered_by: list[str] = []
    for item in header_items:
        for k, v in (item.get("headers") or {}).items():
            lk = k.lower()
            if lk == "server" and v and str(v) not in servers:
                servers.append(str(v))
            elif lk == "x-powered-by" and v and str(v) not in powered_by:
                powered_by.append(str(v))
    fingerprint = _fingerprint(pages, {"server": servers, "powered_by": powered_by})
    fingerprint["origins_seen"] = origin_hosts
    fingerprint["js_libraries"] = sorted({k for k in fingerprint["hints"] if k in ("nextjs", "nuxt", "react", "vue", "jquery", "angular")})
    fingerprint["notable_paths"] = sorted({e["path"] for e in endpoints.values() if e.get("api_like")})

    site_map = {
        "generated_at": utc_now(),
        "start_url": start_url,
        "pages": pages,
        "skipped": skipped[:200],
        "limits": {"max_pages": max_pages, "max_depth": max_depth},
    }
    endpoint_doc = {
        "generated_at": utc_now(),
        "endpoints": sorted(endpoints.values(), key=lambda e: e["url"]),
        "note": "Observed/derived URLs only. api_like is a heuristic. Verify before testing.",
    }
    forms_doc = {"generated_at": utc_now(), "forms": forms_all}
    write_json(out_dir / "site-map.json", site_map)
    write_json(out_dir / "endpoints.json", endpoint_doc)
    write_json(out_dir / "forms.json", forms_doc)
    write_json(out_dir / "fingerprint.json", fingerprint)
    write_json(out_dir / "js-assets.json", {"generated_at": utc_now(), "assets": js_saved, "source_maps": maps_saved})

    lines = [
        "# Recon summary",
        "",
        f"- Generated: {site_map['generated_at']}",
        f"- Start URL: {start_url}",
        f"- Pages crawled: {len(pages)} (max {max_pages}, depth {max_depth})",
        f"- Endpoints derived: {len(endpoints)} (api-like {sum(1 for e in endpoints.values() if e['api_like'])})",
        f"- Forms: {len(forms_all)}",
        f"- JS assets saved: {sum(1 for j in js_saved if j.get('saved'))}/{len(js_records)}",
        f"- Source maps saved: {len(maps_saved)}",
        f"- JS AST status: {js_report_summary.get('status') if js_report_summary else 'not run'}",
        "",
        "## Pages",
        "",
        "| Op | URL | Status | Title | Forms | Inline JS | External JS |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for p in pages:
        lines.append(
            f"| {p['op_id']} | {p['url']} | {p['status']} | {p['title'][:60].replace('|', '/')} | "
            f"{len(p['forms'])} | {p['inline_script_count']} | {len(p['scripts'])} |"
        )
    lines += ["", "## Endpoints (API-like or with params)", ""]
    interesting = [e for e in endpoint_doc["endpoints"] if e["api_like"] or e["query_params"]]
    if not interesting:
        lines.append("None derived yet.")
    for e in interesting[:150]:
        q = (" ?" + ",".join(e["query_params"])) if e["query_params"] else ""
        lines.append(f"- `{e['url']}`{q} — methods={e['methods_observed'] or 'not observed'} sources={e['sources'][:2]}")
    lines += ["", "## Fingerprint", ""]
    for k, v in fingerprint["hints"].items():
        lines.append(f"- {k}: {v[0]}")
    if not fingerprint["hints"]:
        lines.append("No fingerprint hints.")
    lines += ["", "## Coverage gaps / skipped", ""]
    if skipped:
        for s in skipped[:60]:
            lines.append(f"- `{s['url']}` — {s['reason']}")
    else:
        lines.append("None recorded in crawl.")
    if js_report_summary and js_report_summary.get("gaps"):
        for g in js_report_summary["gaps"]:
            lines.append(f"- JS AST {g['status']}: `{g['file']}` — {g['reason']}")
    lines.append("")

    (out_dir / "SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
    session.store.record_tool(
        "recon",
        f"crawled {len(pages)} page(s), {len(endpoints)} endpoint(s), {len(forms_all)} form(s), "
        f"saved {sum(1 for j in js_saved if j.get('saved'))} JS asset(s)",
        data={"pages": len(pages), "endpoints": len(endpoints), "forms": len(forms_all),
              "js_saved": sum(1 for j in js_saved if j.get("saved")), "js_ast_status": (js_report_summary or {}).get("status")},
        artifacts=["recon/SUMMARY.md", "recon/site-map.json", "recon/endpoints.json", "recon/fingerprint.json"],
        tags=["recon"],
    )
    return {
        "pages": len(pages),
        "endpoints": len(endpoints),
        "forms": len(forms_all),
        "js_saved": sum(1 for j in js_saved if j.get("saved")),
        "js_report": js_report_summary,
        "skipped": len(skipped),
        "summary_file": str(out_dir / "SUMMARY.md"),
    }
