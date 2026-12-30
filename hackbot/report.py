"""Report generation from validated findings, captured flags and recorded coverage."""
from __future__ import annotations

from pathlib import Path

from .config import read_json, utc_now, write_json
from .validation import list_confirmed


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def build_report(target_dir: Path) -> dict:
    target_dir = Path(target_dir)
    scope = read_json(target_dir / "scope.json", {}) or {}
    state = read_json(target_dir / "state.json", {}) or {}
    confirmed = list_confirmed(target_dir)
    candidates_dir = target_dir / "findings" / "candidates"
    pending = []
    if candidates_dir.exists():
        for p in sorted(candidates_dir.glob("*.json")):
            d = read_json(p, {}) or {}
            pending.append({"id": d.get("id", p.stem), "title": d.get("title", ""), "class": d.get("class", ""),
                            "source": str(p.relative_to(target_dir))})
    observations = read_json(target_dir / "findings" / "observations.json", []) or []
    flags = read_json(target_dir / "findings" / "flags.json", []) or []
    recon = read_json(target_dir / "recon" / "site-map.json", {}) or {}
    endpoints = read_json(target_dir / "recon" / "endpoints.json", {}) or {}
    js_report = read_json(target_dir / "js-report.json", {}) or {}
    hyps = read_json(target_dir / "hypotheses.json", []) or []
    ops_index = target_dir / "evidence" / "ops" / "INDEX.md"
    op_count = len([p for p in (target_dir / "evidence" / "ops").glob("op_*.json")]) if (target_dir / "evidence" / "ops").exists() else 0

    lines = [
        f"# Security assessment report — {scope.get('target', target_dir.name)}",
        "",
        f"- Generated: {utc_now()}",
        f"- Program / lab: {scope.get('program', '')}",
        f"- Variant: `{scope.get('variant', '')}`",
        f"- Start URL: {scope.get('start_url', '')}",
        f"- Scope patterns: {', '.join(scope.get('in_scope', []))}",
        f"- Rules checked at: {scope.get('rules_checked_at', '')} (`{scope.get('rules_url', '')}`)",
        f"- Operation IDs recorded: {op_count}",
        f"- Validated findings: **{len(confirmed)}**; pending/unvalidated candidates: **{len(pending)}**; "
        f"observations/leads: **{len(observations)}**; captured flags: **{len(flags)}**",
        "",
        "> Only findings that passed `hackbot validate` (required checks, passing controls, repeatable trials, existing "
        "evidence op IDs) appear in the Validated findings section. Everything else is explicitly pending.",
        "",
        "## Validated findings",
        "",
    ]
    if not confirmed:
        lines.append("No validated findings yet.")
    for f in confirmed:
        lines += [
            f"### {f.get('id', '')} — {f.get('title', 'Untitled')}",
            "",
            f"- Class: {f.get('class', 'n/a')}",
            f"- Severity: {f.get('cvss_severity', 'n/a')} (CVSS {f.get('cvss_score', 'n/a')}; `{f.get('cvss', '')}`)",
            f"- Surface: {f.get('surface', 'n/a')}",
            f"- Validated at: {f.get('validated_at', '')}",
            f"- Evidence operations: {', '.join(str(e) for e in (f.get('evidence') or []))}",
            "",
            "**Summary**",
            "",
            str(f.get("summary", "")),
            "",
            "**Impact**",
            "",
            str(f.get("impact", "")),
            "",
            "**Reproduction**",
            "",
        ]
        steps = f.get("reproduction") or f.get("steps") or []
        if isinstance(steps, str):
            steps = [steps]
        if steps:
            for i, s in enumerate(steps, 1):
                lines.append(f"{i}. {s}")
        else:
            lines.append("(no reproduction steps recorded — fix finding JSON before submission)")
        lines += ["", "**Checks**", "", "| Check | Expected | Observed | Passed | Evidence |", "| --- | --- | --- | --- | --- |"]
        for c in f.get("checks", []):
            lines.append(
                f"| {_md_escape(c.get('name', ''))} | {_md_escape(c.get('expected', ''))} | {_md_escape(c.get('observed', ''))} | "
                f"{c.get('passed')} | {', '.join(c.get('evidence_ops', []) or [c.get('op_id', '')])} |"
            )
        lines += ["", "**Controls**", "", "| Control | Expected | Observed | Passed | Evidence |", "| --- | --- | --- | --- | --- |"]
        for c in f.get("controls", []):
            lines.append(
                f"| {_md_escape(c.get('name', ''))} | {_md_escape(c.get('expected', ''))} | {_md_escape(c.get('observed', ''))} | "
                f"{c.get('passed')} | {', '.join(c.get('evidence_ops', []) or [c.get('op_id', '')])} |"
            )
        trials = f.get("trials", {}) or {}
        lines += ["", f"**Repeatability**: {trials.get('consistent', '?')}/{trials.get('attempted', '?')} trials consistent", ""]
        lines += ["**Remediation**", "", str(f.get("remediation", "(not recorded)")), ""]

    lines += ["## Pending / unvalidated candidates", ""]
    if not pending:
        lines.append("None.")
    else:
        lines.append("These are NOT confirmed findings and must not be submitted as-is.")
        lines.append("")
        for p in pending:
            lines.append(f"- `{p['id']}` — {p['title']} ({p['class']}) — `{p['source']}`")

    lines += ["", "## Observations and leads (not findings)", ""]
    if not observations:
        lines.append("None recorded.")
    for o in observations[:120]:
        lines.append(
            f"- [{o.get('severity', 'info')}] {o.get('type')}: {o.get('title', '')} "
            f"(evidence `{o.get('op_id', o.get('id', ''))}`)"
        )
    if len(observations) > 120:
        lines.append(f"- ... {len(observations) - 120} more in `findings/observations.json`")

    lines += ["", "## Captured flags (CTF labs)", ""]
    if not flags:
        lines.append("None captured.")
    else:
        for f in flags:
            lines.append(f"- `{f.get('flag')}` — {f.get('url')} ({f.get('op_id')}, {f.get('found_at')})")

    lines += [
        "",
        "## Coverage and gaps",
        "",
        f"- Pages crawled: {len(recon.get('pages', []))} (limits: {recon.get('limits', {})})",
        f"- Endpoints derived: {len(endpoints.get('endpoints', []))}",
        f"- Observations: {len(observations)}",
        f"- Hypotheses: {len(hyps)} "
        f"(open={sum(1 for h in hyps if h.get('status') == 'open')}, "
        f"blocked={sum(1 for h in hyps if h.get('status') == 'blocked')}, "
        f"rejected={sum(1 for h in hyps if h.get('status') == 'rejected')}, "
        f"confirmed={sum(1 for h in hyps if h.get('status') == 'confirmed')})",
    ]
    if js_report:
        s = js_report.get("summary", {})
        lines += [
            f"- JS AST status: **{str(js_report.get('status', 'unknown')).upper()}** — files {s.get('files_total', 0)} "
            f"(checked {s.get('checked', 0)}, partial {s.get('partial', 0)}, failed {s.get('failed', 0)}, skipped {s.get('skipped', 0)}), "
            f"observations {s.get('observations', 0)}, unresolved {s.get('unresolved', 0)}",
        ]
        gaps = [f for f in js_report.get("files", []) if f.get("status") != "checked"]
        for g in gaps[:25]:
            lines.append(f"  - {g.get('status')}: `{g.get('path')}` — {g.get('reason', '')}")
    lines += [
        "- Crawl limits, skipped links and JS gaps are detailed in `recon/SUMMARY.md` and `js-report.md`.",
        "- Evidence operation index: `evidence/ops/INDEX.md`; full trace: `logs/trace.jsonl`.",
        "",
    ]

    out_dir = target_dir / "report"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    write_json(out_dir / "FINDINGS.json", {"target": scope.get("target"), "generated_at": utc_now(),
                                          "confirmed": confirmed, "pending": pending})
    return {"confirmed": len(confirmed), "pending": len(pending), "observations": len(observations),
            "flags": len(flags), "report": str(out_dir / "REPORT.md")}
