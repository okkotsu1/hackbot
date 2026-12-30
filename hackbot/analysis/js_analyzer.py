"""Python wrapper around the deterministic Babel AST analyzer."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from ..config import TOOLS_DIR, read_json, truncate, utc_now, write_json

ANALYZER_DIR = TOOLS_DIR / "js_ast_analyzer"
ANALYZER_JS = ANALYZER_DIR / "analyzer.js"


def ensure_node_deps() -> None:
    if not ANALYZER_JS.exists():
        raise RuntimeError(f"JS analyzer missing at {ANALYZER_JS}")
    if not (ANALYZER_DIR / "node_modules" / "@babel" / "parser").exists():
        raise RuntimeError(
            "Babel dependencies are not installed. Run: "
            f'cd "{ANALYZER_DIR}" && npm install'
        )


def extract_zip(zip_path: Path, dest: Path) -> list[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    extracted = []
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            target = dest / name
            if not str(target.resolve()).startswith(str(dest.resolve())):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(target)
    return extracted


def safe_js_filename(url: str, index: int) -> str:
    p = urlparse(url)
    base = Path(p.path).name or "script"
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base)[:80]
    if not re.search(r"\.(js|mjs|cjs|jsx|ts|tsx|html?)$", base, re.I):
        base += ".js"
    return f"{index:03d}_{p.hostname or 'host'}_{base}"


def save_js_from_url(session, url: str, js_dir: Path, index: int, tags: list[str] | None = None) -> dict:
    """Fetch a JS asset through the scope-guarded session and save it for AST review."""
    js_dir.mkdir(parents=True, exist_ok=True)
    rec = session.get(url, tags=(tags or []) + ["js-asset"])
    if rec.status == 0 or not rec.body:
        return {"url": url, "saved": None, "status": rec.status, "op_id": rec.op_id, "error": rec.error}
    fname = safe_js_filename(url, index)
    path = js_dir / fname
    path.write_bytes(rec.body)
    return {"url": url, "saved": str(path), "status": rec.status, "op_id": rec.op_id, "bytes": len(rec.body)}


def run_js_analyzer(inputs: list[Path], out_json: Path, cwd: Path | None = None, timeout: int = 900) -> dict:
    ensure_node_deps()
    out_json.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["node", str(ANALYZER_JS), *[str(p) for p in inputs], "--out", str(out_json)]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if not out_json.exists():
        raise RuntimeError(
            "JS analyzer failed to produce a report.\n"
            f"exit={proc.returncode}\nstdout={truncate(proc.stdout, 2000)}\nstderr={truncate(proc.stderr, 2000)}"
        )
    report = json.loads(out_json.read_text(encoding="utf-8"))
    report["runner"] = {"cmd": cmd, "exit": proc.returncode, "stderr_tail": proc.stderr.strip().splitlines()[-1:]}
    return report


def render_js_markdown(report: dict) -> str:
    s = report.get("summary", {})
    lines = [
        "# JavaScript AST analysis report",
        "",
        f"- Generated: {report.get('generated_at', '')}",
        f"- Tool: `{report.get('tool', '')}` v{report.get('version', '')}",
        f"- **Overall status: `{report.get('status', 'unknown').upper()}`**",
        f"- Files: {s.get('files_total', 0)} total — checked {s.get('checked', 0)}, partial {s.get('partial', 0)}, "
        f"failed {s.get('failed', 0)}, skipped {s.get('skipped', 0)}",
        f"- Observations: {s.get('observations', 0)}; unresolved references: {s.get('unresolved', 0)}",
        "",
        "> These are deterministic AST observations, not vulnerability verdicts. "
        "A lead still needs validation (checks, controls, repeatability) before it becomes a finding.",
        "",
        "## Coverage",
        "",
        "| File | Kind | Status | Reason | Units | External scripts | Unresolved |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in report.get("files", []):
        reason = (f.get("reason") or "").replace("|", "\\|")
        ext = len(f.get("external_scripts") or [])
        unres = len(f.get("unresolved_calls") or [])
        lines.append(
            f"| `{f['path']}` | {f.get('kind', '')} | **{f.get('status', '')}** | {reason} | "
            f"{f.get('parsed_units', 0)} | {ext} | {unres} |"
        )
    # gaps first
    gaps = [f for f in report.get("files", []) if f.get("status") != "checked"]
    if gaps:
        lines += ["", "## Coverage gaps (must not be reported as reviewed)", ""]
        for f in gaps:
            lines.append(f"- **{f['status']}** `{f['path']}` — {f.get('reason', '')}")
            for e in (f.get("parse_errors") or [])[:3]:
                lines.append(f"  - parse error line {e.get('line')}: {e.get('message')}")
            if f.get("external_scripts"):
                lines.append("  - external scripts not loaded: " + ", ".join(f"`{x}`" for x in f["external_scripts"][:8]))
    obs = report.get("observations", [])
    lines += ["", "## Observations by type", ""]
    if not obs:
        lines.append("No observations recorded.")
    by_type: dict[str, list[dict]] = {}
    for o in obs:
        by_type.setdefault(o["type"], []).append(o)
    order = ["postmessage_listener", "tainted_html_sink", "tainted_attribute_sink", "tainted_navigation_sink",
             "tainted_code_exec_sink", "postmessage_send", "html_sink", "code_exec_sink", "redirect_sink",
             "dangerous_url", "secret", "network_url", "api_path", "feature_flag", "dom_source", "url_literal"]
    keys = [k for k in order if k in by_type] + [k for k in by_type if k not in order]
    for typ in keys:
        items = by_type[typ]
        lines.append(f"### {typ} ({len(items)})")
        lines.append("")
        for o in items[:80]:
            lines.append(f"- `{o['id']}` **{o['file']}:{o['line']}** [{o.get('severity', 'info')}] — {_compact_detail(o.get('detail', {}))}")
            if o.get("code"):
                lines.append(f"  - `{truncate(o['code'], 220)}`")
        if len(items) > 80:
            lines.append(f"- ... {len(items) - 80} more in `js-report.json`")
        lines.append("")
    unres = report.get("unresolved", [])
    lines += ["", "## Unresolved calls/identifiers", ""]
    if not unres:
        lines.append("None recorded.")
    else:
        lines.append("These identifiers had no local binding and were left unresolved (not guessed across scopes):")
        lines.append("")
        for u in unres[:100]:
            lines.append(f"- `{u['file']}:{u['line']}` `{u['name']}` — {u['reason']}")
        if len(unres) > 100:
            lines.append(f"- ... {len(unres) - 100} more in `js-report.json`")
    lines.append("")
    return "\n".join(lines)


def _compact_detail(detail: dict) -> str:
    d = dict(detail)
    d.pop("key", None)
    keys = ["origin_checked", "source_checked", "origin_checks", "weak_checks", "taint_leads", "sink", "taint_source",
            "url", "method", "via", "kind", "masked", "static_value", "target_origin", "wildcard", "receiver",
            "path", "flag", "note"]
    parts = []
    for k in keys:
        if k in d and d[k] not in (None, "", [], False):
            parts.append(f"{k}={json.dumps(d[k], ensure_ascii=False)}")
    return truncate("; ".join(parts) or json.dumps(d, ensure_ascii=False), 700)


def analyze_paths(target_dir: Path, inputs: list[Path], out_dir: Path | None = None, label: str = "js-report") -> dict:
    target_dir = Path(target_dir)
    out_dir = Path(out_dir) if out_dir else target_dir
    out_json = out_dir / f"{label}.json"
    # Paths passed to node are relative to target_dir where possible for clean report paths
    rel_inputs = []
    for p in inputs:
        p = Path(p)
        try:
            rel_inputs.append(p.resolve().relative_to(target_dir.resolve()))
        except ValueError:
            rel_inputs.append(p.resolve())
    report = run_js_analyzer(rel_inputs, out_json, cwd=target_dir)
    report["analyzed_at"] = utc_now()
    report["inputs"] = [str(p) for p in inputs]
    write_json(out_json, report)
    md = render_js_markdown(report)
    (out_dir / f"{label}.md").write_text(md, encoding="utf-8")
    return report
