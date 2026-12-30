"""Authorization expectation matrix: expected vs observed, kept with evidence IDs.

Input (JSON or dict):
{
  "feature": "Project settings",
  "roles": ["anonymous", "viewer", "editor", "owner"],
  "expectations": [
    {"action": "GET /projects/1", "anonymous": "deny", "viewer": "allow", "editor": "allow", "owner": "allow"}
  ],
  "observations": [
    {"action": "GET /projects/1", "role": "anonymous", "observed": "allow", "op_id": "op_012", "notes": ""}
  ]
}
Expectation values: "allow", "deny", "question" (unknown, must be resolved by a human), or "n/a".
Observed values: "allow", "deny", "error", "not_tested".
"""
from __future__ import annotations

from typing import Any


def _norm_bool(value: Any) -> str:
    if value is True:
        return "allow"
    if value is False:
        return "deny"
    if value is None:
        return "not_tested"
    return str(value).strip().lower()


def evaluate_matrix(matrix: dict) -> dict:
    feature = matrix.get("feature", "")
    roles = [str(r) for r in matrix.get("roles", [])]
    expectations = matrix.get("expectations", [])
    observations = matrix.get("observations", [])
    obs_map: dict[tuple[str, str], dict] = {}
    for o in observations:
        key = (str(o.get("action", "")), str(o.get("role", "")))
        obs_map[key] = o

    seen_actions: list[str] = []
    cells: list[dict] = []
    for exp in expectations:
        action = str(exp.get("action", ""))
        if action in seen_actions:
            continue
        seen_actions.append(action)
        for role in roles:
            expected = _norm_bool(exp.get(role, "n/a"))
            obs = obs_map.get((action, role))
            observed = _norm_bool(obs.get("observed", "not_tested")) if obs else "not_tested"
            op_id = obs.get("op_id") if obs else None
            evidence = obs.get("evidence") if obs else None
            notes = obs.get("notes", "") if obs else ""
            if expected in ("n/a", "na", "not_applicable"):
                status = "not_applicable"
            elif expected == "question":
                status = "question_unresolved"
            elif observed == "not_tested":
                status = "not_tested"
            elif observed == "error":
                status = "error"
            elif observed not in ("allow", "deny"):
                status = "observed_unclear"
            elif expected == observed:
                status = "pass"
            elif expected == "deny" and observed == "allow":
                status = "bypass_suspected"
            else:
                status = "unexpected_deny"
            cells.append({
                "action": action,
                "role": role,
                "expected": expected,
                "observed": observed,
                "status": status,
                "op_id": op_id,
                "evidence": evidence,
                "notes": notes,
                "requires_validation": status == "bypass_suspected",
            })

    # observations for actions not listed in expectations
    unknown_obs = [o for o in observations if (str(o.get("action", "")), str(o.get("role", ""))) not in
                   {(str(e.get("action", "")), str(r)) for e in expectations for r in roles}]
    counts: dict[str, int] = {}
    for c in cells:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    bypasses = [c for c in cells if c["status"] == "bypass_suspected"]
    incomplete = any(c["status"] in ("not_tested", "question_unresolved", "error", "observed_unclear") for c in cells)
    if bypasses:
        verdict = "broken_access_control_suspected"
    elif incomplete:
        verdict = "incomplete"
    elif cells:
        verdict = "no_mismatch_observed"
    else:
        verdict = "empty"
    return {
        "feature": feature,
        "roles": roles,
        "verdict": verdict,
        "summary": {
            "cells": len(cells),
            "counts": counts,
            "bypass_suspected": len(bypasses),
            "untested_or_unclear": sum(1 for c in cells if c["status"] in ("not_tested", "question_unresolved", "error", "observed_unclear")),
            "unknown_observations": len(unknown_obs),
        },
        "cells": cells,
        "bypass_candidates": bypasses,
        "unknown_observations": unknown_obs,
        "notes": [
            "A bypass_suspected cell is a lead, not a confirmed finding. Re-test with a second account, capture operation IDs, and run the validator.",
        ],
    }


def render_markdown(result: dict) -> str:
    roles = result.get("roles", [])
    cells = result.get("cells", [])
    actions: list[str] = []
    for c in cells:
        if c["action"] not in actions:
            actions.append(c["action"])
    lookup = {(c["action"], c["role"]): c for c in cells}
    lines = [
        f"# Authorization matrix — {result.get('feature') or 'untitled feature'}",
        "",
        f"**Verdict: `{result.get('verdict')}`**",
        "",
    ]
    counts = result.get("summary", {}).get("counts", {})
    lines.append("Counts: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    lines += ["", "| Action | " + " | ".join(roles) + " |", "| --- | " + " | ".join("---" for _ in roles) + " |"]
    icon = {"pass": "PASS", "bypass_suspected": "**BYPASS?**", "unexpected_deny": "unexpected-deny",
            "not_tested": "not-tested", "question_unresolved": "question", "error": "error",
            "not_applicable": "n/a", "observed_unclear": "unclear"}
    for action in actions:
        row = [f"`{action}`"]
        for role in roles:
            c = lookup.get((action, role))
            if not c:
                row.append("-")
                continue
            val = icon.get(c["status"], c["status"])
            extra = f" (`{c['op_id']}`)" if c.get("op_id") else ""
            row.append(f"{c['expected']} → {c['observed']} {val}{extra}")
        lines.append("| " + " | ".join(row) + " |")
    bypass = result.get("bypass_candidates", [])
    if bypass:
        lines += ["", "## Bypass candidates requiring validation", ""]
        for c in bypass:
            lines.append(
                f"- **{c['action']}** as `{c['role']}`: expected `{c['expected']}`, observed `{c['observed']}`"
                + (f", evidence `{c['op_id']}`" if c.get("op_id") else ", NO operation ID recorded")
                + (f" — {c['notes']}" if c.get("notes") else "")
            )
    unknown = result.get("unknown_observations", [])
    if unknown:
        lines += ["", "## Observations with actions missing from expectations", ""]
        for o in unknown:
            lines.append(f"- `{o}`")
    lines.append("")
    return "\n".join(lines)
