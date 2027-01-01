"""Command line interface for hackbot."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse

from . import __version__
from .config import current_target_name, read_json, target_dir, targets_dir, truncate, write_json
from .evidence import EvidenceStore
from .http import make_session
from .scope import ScopeError


def _out(data) -> None:
    if isinstance(data, str):
        print(data)
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))


def _resolve_url(base: str, value: str) -> str:
    if value.startswith("http://") or value.startswith("https://"):
        return value
    return urljoin(base.rstrip("/") + "/", value.lstrip("/"))


def _header_list(items: list[str] | None) -> dict[str, str]:
    out = {}
    for h in items or []:
        if ":" not in h:
            raise SystemExit(f"Bad header '{h}', expected 'Name: value'")
        k, v = h.split(":", 1)
        out[k.strip()] = v.strip()
    return out


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def cmd_init(args) -> int:
    from .target import init_target

    tdir = init_target(
        args.name, args.url, hosts=args.host, excludes=args.exclude, program=args.program,
        rules_url=args.rules_url, variant=args.variant, accounts=args.account,
        max_rps=args.max_rps, max_requests=args.max_requests, allow_private=args.allow_private,
        rules_checked_at=args.rules_checked_at, lab_note=args.note, force=args.force,
    )
    print(f"Initialized target workspace: {tdir}")
    print("Next steps:")
    print(f"  1. Edit {tdir / 'scope.json'} and {tdir / 'CLAUDE.md'} to match the real program rules.")
    print(f"  2. Run: hackbot recon --target {tdir.name}")
    print(f"  3. Run: hackbot loop --target {tdir.name}")
    return 0


def cmd_targets(args) -> int:
    from .target import list_targets

    rows = list_targets()
    if args.json:
        _out(rows)
        return 0
    if not rows:
        print("No targets yet. Run `hackbot init <name> --url <url>`.")
        return 0
    try:
        cur = current_target_name(None)
    except SystemExit:
        cur = None
    print(f"{'':2} {'name':28} {'variant':16} {'reqs':>6} {'flags':>5}  start_url")
    for r in rows:
        mark = "*" if r["name"] == cur else " "
        print(f"{mark:2} {r['name'][:28]:28} {r['variant'][:16]:16} {r['requests']:>6} {r['flags']:>5}  {r['start_url']}")
    return 0


def cmd_use(args) -> int:
    from .config import set_current_target

    d = targets_dir() / args.name
    if not d.exists():
        raise SystemExit(f"Target '{args.name}' does not exist")
    set_current_target(args.name)
    print(f"Current target: {args.name}")
    return 0


def cmd_show(args) -> int:
    tdir = target_dir(args.target)
    scope = read_json(tdir / "scope.json", {})
    state = read_json(tdir / "state.json", {})
    flags = read_json(tdir / "findings" / "flags.json", []) or []
    obs = read_json(tdir / "findings" / "observations.json", []) or []
    hyps = read_json(tdir / "hypotheses.json", []) or []
    print(f"Target: {tdir.name}  ({tdir})")
    print(f"  start_url : {scope.get('start_url')}")
    print(f"  variant   : {scope.get('variant')}   program: {scope.get('program')}")
    print(f"  in_scope  : {', '.join(scope.get('in_scope', []))}")
    print(f"  out_scope : {', '.join(scope.get('out_of_scope', [])) or 'none recorded'}")
    print(f"  limits    : max_rps={scope.get('max_rps')} max_requests={scope.get('max_requests')} allow_private_ips={scope.get('allow_private_ips')}")
    print(f"  phase     : {state.get('phase')}  stop_reason={state.get('stop_reason')}")
    print(f"  operations: {state.get('counters', {}).get('requests', 0)} requests, total ops={len(list((tdir / 'evidence' / 'ops').glob('op_*.json')))}")
    print(f"  hypotheses: {len(hyps)} (open={sum(1 for h in hyps if h.get('status') == 'open')}, confirmed={sum(1 for h in hyps if h.get('status') == 'confirmed')})")
    print(f"  observations: {len(obs)}   flags: {len(flags)}")
    for f in flags:
        print(f"    FLAG {f.get('flag')}  ({f.get('op_id')}, {f.get('url')})")
    if args.json:
        _out({"scope": scope, "state": state, "flags": flags, "hypotheses": hyps,
              "observations_count": len(obs)})
    return 0


def cmd_request(args) -> int:
    tdir = target_dir(args.target)
    scope = read_json(tdir / "scope.json", {})
    session = make_session(tdir, insecure=args.insecure)
    url = _resolve_url(scope.get("start_url", ""), args.url)
    headers = _header_list(args.header)
    data = args.data
    content = None
    if args.data_file:
        content = Path(args.data_file).read_bytes()
    kwargs = {}
    if args.json_body is not None:
        kwargs["json"] = json.loads(args.json_body)
    elif content is not None:
        kwargs["content"] = content
    elif data is not None:
        kwargs["data"] = data
    try:
        rec = session.request(args.method.upper(), url, headers=headers, allow_redirects=not args.no_redirects,
                              tags=["cli", "request"], note=args.note, **kwargs)
    except ScopeError as exc:
        print(f"SCOPE BLOCKED: {exc}", file=sys.stderr)
        return 3
    print(f"{rec.op_id}  {args.method.upper()} {rec.request_url} -> {rec.status} ({rec.elapsed_ms:.0f} ms, {len(rec.body)} bytes) final={rec.url}")
    if rec.history:
        for hop in rec.history:
            print(f"  redirect: {hop['status']} {hop['url']} -> {hop.get('next_url')}" + (f" [BLOCKED: {hop.get('blocked')}]" if hop.get("blocked") else ""))
    if rec.error:
        print(f"  error: {rec.error}", file=sys.stderr)
    ct = rec.header("Content-Type")
    if args.show_headers:
        for k, v in rec.headers.items():
            print(f"  {k}: {v}")
    body_text = rec.text
    if body_text:
        limit = 4000 if args.body else 1200
        print(truncate(body_text, limit))
    if args.save:
        p = tdir / "findings" / "responses" / f"{rec.op_id}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(rec.body)
        print(f"saved body -> {p}")
    return 0 if rec.status and not rec.error else 1


def cmd_recon(args) -> int:
    from .recon import run_recon

    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)
    try:
        res = run_recon(session, tdir, start_url=args.start_url, max_pages=args.max_pages,
                        max_depth=args.max_depth, max_js=args.max_js, analyze_js=not args.no_js_analysis)
    except ScopeError as exc:
        print(f"SCOPE BLOCKED: {exc}", file=sys.stderr)
        return 3
    _out(res)
    print(f"\nSummary: {res['summary_file']}")
    return 0


def cmd_js(args) -> int:
    from .analysis.js_analyzer import analyze_paths, save_js_from_url

    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)
    inputs: list[Path] = []
    for raw in args.paths or []:
        p = Path(raw)
        if not p.is_absolute() and not p.exists():
            p = tdir / raw
        inputs.append(p)
    if args.url:
        js_dir = tdir / "js"
        existing = {x.name.split("_")[-1] for x in js_dir.glob("*.js")} if js_dir.exists() else set()
        idx = len(list(js_dir.glob("*"))) + 1 if js_dir.exists() else 1
        for u in args.url:
            full = _resolve_url(read_json(tdir / "scope.json", {}).get("start_url", ""), u)
            saved = save_js_from_url(session, full, js_dir, idx, tags=["cli", "js"])
            idx += 1
            print(f"saved: {saved}")
            if saved.get("saved"):
                inputs.append(Path(saved["saved"]))
    if not inputs:
        # default: all saved JS plus inline-script HTML pages from recon
        js_dir = tdir / "js"
        if js_dir.exists():
            inputs.extend(sorted(p for p in js_dir.glob("*") if p.is_file() and p.suffix.lower() in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm")))
        pages_dir = tdir / "recon" / "pages"
        if pages_dir.exists():
            inputs.extend(sorted(pages_dir.glob("page_*.html"))[:30])
    if not inputs:
        print("No JS inputs. Run `hackbot recon` first or pass paths/--url.", file=sys.stderr)
        return 2
    report = analyze_paths(tdir, inputs, out_dir=tdir, label=args.label)
    s = report.get("summary", {})
    print(f"JS AST status: {report['status']} — files={s.get('files_total')} checked={s.get('checked')} partial={s.get('partial')} "
          f"failed={s.get('failed')} skipped={s.get('skipped')} observations={s.get('observations')} unresolved={s.get('unresolved')}")
    print(f"Report: {tdir / (args.label + '.md')} and {tdir / (args.label + '.json')}")
    session.store.record_tool(
        f"js:{args.label}", f"JS AST analysis {report['status']}",
        data={"status": report["status"], **{k: s.get(k) for k in ("files_total", "checked", "partial", "failed", "skipped", "observations", "unresolved")}},
        artifacts=[f"{args.label}.md", f"{args.label}.json"], tags=["js", "ast"],
    )
    if args.print_observations:
        for o in report.get("observations", []):
            print(f"- {o['id']} [{o.get('severity')}] {o['type']} {o['file']}:{o['line']} {json.dumps(o.get('detail', {}), ensure_ascii=False)[:220]}")
    return 0 if report["status"] in ("complete", "partial") else 1


def cmd_probe(args) -> int:
    from .probes import run_all_probes, run_headers_probe, run_reflection_probe

    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)
    try:
        if args.only == "reflect":
            res = run_reflection_probe(session, tdir, max_tests=args.max_reflect)
        elif args.only == "headers":
            res = run_headers_probe(session, tdir)
        else:
            res = run_all_probes(session, tdir, max_reflect=args.max_reflect)
    except ScopeError as exc:
        print(f"SCOPE BLOCKED: {exc}", file=sys.stderr)
        return 3
    if args.only == "all":
        print(f"headers probe: {len(res['headers']['results'])} URL(s); reflection probe: {res['reflect']['tests']} test(s), {res['reflect']['reflections']} reflection(s)")
    else:
        _out(res)
    return 0


def cmd_reflect(args) -> int:
    from .analysis.reflect import classify_reflection

    tdir = target_dir(args.target)
    store = EvidenceStore(tdir)
    if args.body_file:
        body = Path(args.body_file).read_text(encoding="utf-8", errors="replace")
        ct = args.content_type
        marker = args.marker or args.op_id
        if not marker:
            raise SystemExit("Provide the marker (e.g. `hackbot reflect hbref1234 --body-file resp.html`)")
    else:
        if not args.op_id or not args.marker:
            raise SystemExit("Usage: hackbot reflect <op_id> <marker>  (or <marker> --body-file <file>)")
        marker = args.marker
        body = store.body(args.op_id).decode("utf-8", "replace")
        op = store.load(args.op_id) or {}
        ct = args.content_type or op.get("response", {}).get("content_type", "")
    if args.op_id and not args.body_file and not store.load(args.op_id):
        raise SystemExit(f"Operation {args.op_id} not found")
    result = classify_reflection(body, marker, ct)
    _out(result)
    store.record_tool("reflect", f"marker '{marker}' found={result['found']}: {result['summary']}",
                      data=result, tags=["reflect"])
    return 0


def cmd_diff(args) -> int:
    from .analysis.diff import compare_files, compare_responses

    tdir = target_dir(args.target) if args.target else None
    if args.op_a and args.op_b:
        if not tdir:
            raise SystemExit("--target is required when comparing op IDs")
        store = EvidenceStore(tdir)
        a = store.body(args.op_a)
        b = store.body(args.op_b)
        op_a = store.load(args.op_a) or {}
        res = compare_responses(a, b, ignore_fields=args.ignore_field, default_ignore=not args.no_default_ignore,
                                ignore_line_patterns=args.ignore_line, content_type=op_a.get("response", {}).get("content_type", ""))
        res["left_op"] = args.op_a
        res["right_op"] = args.op_b
    elif args.files and len(args.files) == 2:
        res = compare_files(args.files[0], args.files[1], ignore_fields=args.ignore_field,
                            default_ignore=not args.no_default_ignore, ignore_line_patterns=args.ignore_line)
    else:
        raise SystemExit("Provide two op IDs (--op-a/--op-b) or two files.")
    if args.out:
        write_json(Path(args.out), res)
    _out(res)
    return 0


def cmd_authz(args) -> int:
    from .analysis.authz import evaluate_matrix, render_markdown

    tdir = target_dir(args.target)
    matrix = json.loads(Path(args.matrix).read_text(encoding="utf-8"))
    result = evaluate_matrix(matrix)
    md = render_markdown(result)
    out_md = Path(args.out) if args.out else tdir / "matrix" / f"{Path(args.matrix).stem}.md"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md, encoding="utf-8")
    write_json(out_md.with_suffix(".json"), result)
    print(md)
    print(f"Saved: {out_md} and {out_md.with_suffix('.json')}")
    store = EvidenceStore(tdir)
    store.record_tool("authz", f"authorization matrix -> {result['verdict']}",
                      data={"verdict": result["verdict"], "summary": result["summary"]},
                      artifacts=[str(out_md.relative_to(tdir)), str(out_md.with_suffix('.json').relative_to(tdir))],
                      tags=["authz"])
    return 0


def cmd_cvss(args) -> int:
    from .vuln import cvss

    if args.help_metrics:
        for k, v in cvss.METRIC_HELP.items():
            print(f"{k}: {v}")
        return 0
    if not args.vector:
        raise SystemExit("Provide a CVSS:3.1 vector or --help-metrics")
    try:
        res = cvss.score_vector(args.vector)
    except ValueError as exc:
        print(f"Invalid vector: {exc}", file=sys.stderr)
        return 2
    _out(res.to_dict())
    return 0


def cmd_validate(args) -> int:
    from .validation import validate_candidates, validate_file

    tdir = target_dir(args.target)
    if not args.files:
        results = validate_candidates(tdir, save=not args.no_save)
        _out([{k: r.get(k) for k in ("finding_id", "title", "verdict", "reasons", "required_actions", "warnings")} for r in results])
        return 0
    code = 0
    for f in args.files:
        res = validate_file(tdir, Path(f), save=not args.no_save, min_trials=args.min_trials,
                            require_control=not args.no_control)
        _out({k: res.get(k) for k in ("finding_id", "title", "verdict", "reasons", "required_actions", "warnings", "summary", "cvss")})
        if res["verdict"] != "confirmed":
            code = 1
    return code


def cmd_hypothesis(args) -> int:
    from . import hypotheses as hyp

    tdir = target_dir(args.target)
    if args.hyp_cmd == "list":
        items = hyp.load(tdir)
        if args.json:
            _out(items)
        else:
            print(hyp.render_table(items))
        return 0
    if args.hyp_cmd == "add":
        h = hyp.add_hypothesis(tdir, args.title, surface=args.surface or "", mechanism=args.mechanism or "",
                               test_plan=args.test_plan or "", confidence=args.confidence,
                               evidence_for=args.evidence_for, evidence_against=args.evidence_against,
                               next_probe=args.next_probe or "", hypothesis_id=args.id)
        _out(h)
        return 0
    if args.hyp_cmd == "update":
        h = hyp.update_hypothesis(tdir, args.id, status=args.status, note=args.note, evidence_for=args.evidence_for,
                                  evidence_against=args.evidence_against, next_probe=args.next_probe,
                                  confidence=args.confidence, finding_id=args.finding)
        _out(h)
        return 0
    if args.hyp_cmd == "show":
        items = hyp.load(tdir)
        h = next((x for x in items if x.get("id") == args.id), None)
        if not h:
            raise SystemExit(f"Hypothesis {args.id} not found")
        _out(h)
        return 0
    return 1


def cmd_worker(args) -> int:
    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)
    res = run_worker(tdir, args.role, mission=args.mission or "", hypothesis_id=args.hypothesis,
                     finding_path=args.finding, extra_context=args.context or "", backend=args.backend,
                     model=args.model, timeout=args.timeout, session=session)
    _out(res)
    if res.get("status") == "packet_ready":
        print(f"\nPrompt packet: {res['packet']}")
    return 0 if res.get("status") in ("completed", "packet_ready") else 1


def cmd_loop(args) -> int:
    from .loop import run_loop

    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)
    try:
        res = run_loop(tdir, session, max_iterations=args.iterations, time_limit_minutes=args.time,
                       backend=args.backend, worker_timeout=args.timeout, max_reflect=args.max_reflect,
                       force_recon=args.force_recon)
    except ScopeError as exc:
        print(f"SCOPE BLOCKED: {exc}", file=sys.stderr)
        return 3
    print(f"Loop finished: {res['stop_reason']} ({res['elapsed_minutes']} min)")
    print(f"Snapshot: {res['final_snapshot']}")
    for it in res["iterations"]:
        print(f"  iter {it['iteration']}: role={it['mission']['role']} hyp={it['mission'].get('hypothesis_id')} "
              f"worker={it['worker'].get('status')} changed={it['changed']}")
        if it["worker"].get("packet"):
            print(f"    packet: {it['worker']['packet']}")
    print(f"Report: {res['report']['report']}")
    return 0


def cmd_keepalive(args) -> int:
    from .keepalive import run_keepalive

    tdir = target_dir(args.target)
    session = make_session(tdir, insecure=args.insecure)

    def show_ping(item: dict) -> None:
        if item.get("op_id"):
            print(f"{item['op_id']}  GET -> {item['status']} ({item.get('elapsed_ms', 0):.0f} ms)")
        else:
            print(f"keepalive error: {item.get('error')}")

    res = run_keepalive(
        session, tdir, url=args.url, interval=args.interval,
        duration_minutes=args.duration, max_pings=args.count, on_ping=show_ping,
    )
    print(f"Keepalive stopped: {res['stop_reason']} after {res['pings']} ping(s) ({res['elapsed_seconds']}s)")
    return 0 if res["stop_reason"] != "scope_blocked" else 3


def cmd_report(args) -> int:
    from .report import build_report

    tdir = target_dir(args.target)
    res = build_report(tdir)
    _out(res)
    return 0


def cmd_obs(args) -> int:
    tdir = target_dir(args.target)
    obs = read_json(tdir / "findings" / "observations.json", []) or []
    if args.type:
        obs = [o for o in obs if o.get("type") == args.type or o.get("severity") == args.type]
    if args.json:
        _out(obs)
    else:
        for o in obs[-args.limit:]:
            print(f"{o.get('id')} [{o.get('severity')}] {o.get('type')}: {o.get('title', '')}")
    return 0


def cmd_flags(args) -> int:
    tdir = target_dir(args.target)
    flags = read_json(tdir / "findings" / "flags.json", []) or []
    for f in flags:
        print(f"{f.get('flag')}  {f.get('op_id')}  {f.get('url')}  {f.get('found_at')}")
    if not flags:
        print("No flags captured.")
    return 0


def cmd_evidence(args) -> int:
    tdir = target_dir(args.target)
    store = EvidenceStore(tdir)
    if args.op_id:
        op = store.load(args.op_id)
        if not op:
            raise SystemExit(f"Operation {args.op_id} not found")
        _out(op)
    else:
        index = tdir / "evidence" / "ops" / "INDEX.md"
        print(index.read_text(encoding="utf-8") if index.exists() else "No operations yet.")
    return 0


def cmd_export(args) -> int:
    """Create a shareable redacted JSON bundle of the target's workspace (no raw secrets)."""
    from .config import utc_now
    from .scope import ScopeGuard

    tdir = target_dir(args.target)
    scope = read_json(tdir / "scope.json", {})
    guard = ScopeGuard(scope, state_path=tdir / "state.json")
    store = EvidenceStore(tdir)
    ops = []
    for op in store.all_ops():
        if args.kind and op.get("kind") != args.kind:
            continue
        ops.append(op)
    bundle = {
        "exported_at": utc_now(),
        "version": __version__,
        "scope": scope,
        "hypotheses": read_json(tdir / "hypotheses.json", []) or [],
        "observations": read_json(tdir / "findings" / "observations.json", []) or [],
        "flags": read_json(tdir / "findings" / "flags.json", []) or [],
        "findings": read_json(tdir / "findings" / "index.json", {}) or {},
        "js_report_summary": (read_json(tdir / "js-report.json", {}) or {}).get("summary"),
        "operations": ops,
        "note": "Operation records are redacted for sensitive headers. Raw requests/responses are not included.",
    }
    out = Path(args.out) if args.out else tdir / "report" / "export.json"
    write_json(out, bundle)
    print(f"Wrote {out} ({len(ops)} operations)")
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hackbot", description="Supervised, evidence-first bug bounty / CTF agent harness")
    p.add_argument("--version", action="version", version=f"hackbot {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_target(sp, required=False):
        sp.add_argument("--target", "-t", default=None, required=required, help="Target workspace name (default: current)")

    # init
    sp = sub.add_parser("init", help="Create a target workspace from templates")
    sp.add_argument("name")
    sp.add_argument("--url", required=True, help="Start URL (absolute)")
    sp.add_argument("--host", action="append", default=[], help="Additional in-scope host/pattern (repeatable)")
    sp.add_argument("--exclude", action="append", default=[], help="Out-of-scope pattern (repeatable)")
    sp.add_argument("--program", default=None)
    sp.add_argument("--rules-url", default=None)
    sp.add_argument("--variant", choices=["bugbounty", "blackbox-arena"], default="bugbounty")
    sp.add_argument("--account", action="append", default=[], help="Account/role label (no secrets)")
    sp.add_argument("--max-rps", type=float, default=2.0)
    sp.add_argument("--max-requests", type=int, default=2000)
    sp.add_argument("--allow-private", action="store_true", help="Allow private/loopback IP targets (local labs only)")
    sp.add_argument("--rules-checked-at", default=None)
    sp.add_argument("--note", default=None)
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("targets", help="List target workspaces")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_targets)

    sp = sub.add_parser("use", help="Set current target")
    sp.add_argument("name")
    sp.set_defaults(func=cmd_use)

    sp = sub.add_parser("show", help="Show target status")
    add_target(sp)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_show)

    sp = sub.add_parser("request", help="Send a scope-checked HTTP request")
    add_target(sp)
    sp.add_argument("method", choices=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    sp.add_argument("url", help="Absolute URL or path relative to start_url")
    sp.add_argument("-H", "--header", action="append", default=[])
    sp.add_argument("-d", "--data")
    sp.add_argument("--data-file")
    sp.add_argument("--json", dest="json_body")
    sp.add_argument("--no-redirects", action="store_true")
    sp.add_argument("--show-headers", action="store_true")
    sp.add_argument("--body", action="store_true", help="Show up to 4000 chars of body")
    sp.add_argument("--save", action="store_true", help="Save response body under findings/responses/")
    sp.add_argument("--note")
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_request)

    sp = sub.add_parser("recon", help="Crawl, map endpoints/forms, fingerprint, save JS, run AST")
    add_target(sp)
    sp.add_argument("--start-url")
    sp.add_argument("--max-pages", type=int, default=30)
    sp.add_argument("--max-depth", type=int, default=2)
    sp.add_argument("--max-js", type=int, default=80)
    sp.add_argument("--no-js-analysis", action="store_true")
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_recon)

    sp = sub.add_parser("js", help="Run the Babel AST analyzer on saved JS/HTML/URLs")
    add_target(sp)
    sp.add_argument("paths", nargs="*")
    sp.add_argument("--url", action="append", default=[], help="Fetch and save a JS URL first (repeatable)")
    sp.add_argument("--label", default="js-report")
    sp.add_argument("--print-observations", action="store_true")
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_js)

    sp = sub.add_parser("probe", help="Bounded low-noise probes (reflection, headers, CORS)")
    add_target(sp)
    sp.add_argument("--only", choices=["all", "reflect", "headers"], default="all")
    sp.add_argument("--max-reflect", type=int, default=15)
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("reflect", help="Classify marker reflection context in a saved response")
    add_target(sp)
    sp.add_argument("op_id", nargs="?")
    sp.add_argument("marker", nargs="?")
    sp.add_argument("--body-file")
    sp.add_argument("--content-type", default="")
    sp.set_defaults(func=cmd_reflect)

    sp = sub.add_parser("diff", help="Compare two responses (ops or files), JSON-aware")
    add_target(sp)
    sp.add_argument("--op-a")
    sp.add_argument("--op-b")
    sp.add_argument("files", nargs="*")
    sp.add_argument("--ignore-field", action="append", default=[])
    sp.add_argument("--ignore-line", action="append", default=[])
    sp.add_argument("--no-default-ignore", action="store_true")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("authz", help="Evaluate an authorization expectation matrix")
    add_target(sp)
    sp.add_argument("matrix")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_authz)

    sp = sub.add_parser("cvss", help="CVSS v3.1 calculator")
    sp.add_argument("vector", nargs="?")
    sp.add_argument("--help-metrics", action="store_true")
    sp.set_defaults(func=cmd_cvss)

    sp = sub.add_parser("validate", help="Run validator verdict engine on candidate findings")
    add_target(sp)
    sp.add_argument("files", nargs="*")
    sp.add_argument("--min-trials", type=int, default=2)
    sp.add_argument("--no-control", action="store_true")
    sp.add_argument("--no-save", action="store_true")
    sp.set_defaults(func=cmd_validate)

    sp = sub.add_parser("hypothesis", help="Manage hypotheses")
    add_target(sp)
    hsub = sp.add_subparsers(dest="hyp_cmd", required=True)
    h = hsub.add_parser("list")
    h.add_argument("--json", action="store_true")
    h = hsub.add_parser("add")
    h.add_argument("title")
    h.add_argument("--surface", default="")
    h.add_argument("--mechanism", default="")
    h.add_argument("--test-plan", default="")
    h.add_argument("--confidence", choices=["low", "medium", "high"], default="low")
    h.add_argument("--evidence-for", action="append", default=[])
    h.add_argument("--evidence-against", action="append", default=[])
    h.add_argument("--next-probe", default="")
    h.add_argument("--id")
    h = hsub.add_parser("update")
    h.add_argument("id")
    h.add_argument("--status", choices=["open", "in_progress", "blocked", "rejected", "confirmed"])
    h.add_argument("--note")
    h.add_argument("--evidence-for", action="append", default=[])
    h.add_argument("--evidence-against", action="append", default=[])
    h.add_argument("--next-probe")
    h.add_argument("--confidence", choices=["low", "medium", "high"])
    h.add_argument("--finding")
    h = hsub.add_parser("show")
    h.add_argument("id")
    sp.set_defaults(func=cmd_hypothesis)

    sp = sub.add_parser("worker", help="Build a worker prompt packet and optionally run an agent backend")
    add_target(sp)
    sp.add_argument("role", help="recon|js|exploiter|validator|reporter")
    sp.add_argument("--mission", default="")
    sp.add_argument("--hypothesis")
    sp.add_argument("--finding")
    sp.add_argument("--context", default="")
    sp.add_argument("--backend", default="none", help="none|claude|codex|opencode|openai|anthropic")
    sp.add_argument("--model")
    sp.add_argument("--timeout", type=int, default=900)
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_worker)

    sp = sub.add_parser("loop", help="Run the coordinator loop (deterministic pipeline + bounded workers)")
    add_target(sp)
    sp.add_argument("--iterations", type=int, default=None)
    sp.add_argument("--time", type=float, default=None, help="Time limit in minutes")
    sp.add_argument("--backend", default="none")
    sp.add_argument("--timeout", type=int, default=900, help="Per-worker timeout seconds")
    sp.add_argument("--max-reflect", type=int, default=12)
    sp.add_argument("--force-recon", action="store_true")
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_loop)

    sp = sub.add_parser("keepalive", help="Send periodic scope-checked GET pings to keep an idle-timed lab alive")
    add_target(sp)
    sp.add_argument("--url", default=None, help="Path or URL to ping (default: target start_url)")
    sp.add_argument("--interval", type=float, default=300.0, help="Seconds between pings (default: 300)")
    sp.add_argument("--duration", type=float, default=None, help="Stop after this many minutes")
    sp.add_argument("--count", type=int, default=None, help="Stop after this many pings")
    sp.add_argument("--insecure", action="store_true")
    sp.set_defaults(func=cmd_keepalive)

    sp = sub.add_parser("report", help="Generate report/REPORT.md and FINDINGS.json")
    add_target(sp)
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("obs", help="List observations/leads")
    add_target(sp)
    sp.add_argument("--type")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_obs)

    sp = sub.add_parser("flags", help="List captured flags")
    add_target(sp)
    sp.set_defaults(func=cmd_flags)

    sp = sub.add_parser("evidence", help="Show operation index or one operation")
    add_target(sp)
    sp.add_argument("op_id", nargs="?")
    sp.set_defaults(func=cmd_evidence)

    sp = sub.add_parser("export", help="Write a redacted JSON bundle for review/sharing")
    add_target(sp)
    sp.add_argument("--kind", choices=["http", "tool"])
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_export)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ScopeError as exc:
        print(f"SCOPE BLOCKED: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
