"""Deterministic validation gate for candidate findings.

The validator produces a verdict from code-visible rules:
  - required checks must all have passed
  - control checks must all have passed (the effect must not appear in the control)
  - repeatability must be met (default: at least 2 trials, all consistent)
  - evidence must reference recorded operation IDs that exist
  - unresolved blockers or flagged noise force INCONCLUSIVE
Verdicts: confirmed | inconclusive | rejected
"""
from __future__ import annotations

import re
from typing import Any, Callable

OP_ID_RE = re.compile(r"^op_\d{3,}$")


def _passed(value: Any) -> bool | None:
    if value is True or value is False:
        return value
    if value is None:
        return None
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("pass", "passed", "true", "yes"):
            return True
        if low in ("fail", "failed", "false", "no"):
            return False
    return None


def _evidence_ids(finding: dict) -> list[str]:
    ids: list[str] = []

    def add(x: Any) -> None:
        if isinstance(x, str) and OP_ID_RE.match(x.strip()):
            if x.strip() not in ids:
                ids.append(x.strip())
        elif isinstance(x, dict):
            for key in ("op_id", "operation_id", "id"):
                v = x.get(key)
                if isinstance(v, str) and OP_ID_RE.match(v.strip()) and v.strip() not in ids:
                    ids.append(v.strip())

    for e in finding.get("evidence", []) or []:
        add(e)
    for section in ("checks", "controls"):
        for item in finding.get(section, []) or []:
            if not isinstance(item, dict):
                continue
            for key in ("evidence_ops", "evidence_op", "op_id", "operation_id"):
                v = item.get(key)
                if isinstance(v, list):
                    for x in v:
                        add(x)
                else:
                    add(v)
            ev = item.get("evidence")
            if isinstance(ev, list):
                for x in ev:
                    add(x)
            else:
                add(ev)
    return ids


def evaluate_finding(
    finding: dict,
    *,
    min_trials: int = 2,
    require_control: bool = True,
    evidence_exists: Callable[[str], bool] | None = None,
) -> dict:
    reasons: list[str] = []
    required_actions: list[str] = []
    warnings: list[str] = []
    verdict = "confirmed"

    def reject(reason: str, action: str) -> None:
        nonlocal verdict
        reasons.append("rejected: " + reason)
        if action:
            required_actions.append(action)
        verdict = "rejected"

    def inconclusive(reason: str, action: str) -> None:
        nonlocal verdict
        reasons.append("inconclusive: " + reason)
        if action:
            required_actions.append(action)
        if verdict != "rejected":
            verdict = "inconclusive"

    if not isinstance(finding, dict):
        return {"verdict": "inconclusive", "reasons": ["inconclusive: finding must be a JSON object"],
                "required_actions": ["provide a finding JSON object"], "warnings": []}

    checks = finding.get("checks") or []
    controls = finding.get("controls") or []
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        inconclusive("checks must be a list of objects", "fix finding schema: checks[]")
        checks = []
    if not isinstance(controls, list) or not all(isinstance(c, dict) for c in controls):
        inconclusive("controls must be a list of objects", "fix finding schema: controls[]")
        controls = []

    required = [c for c in checks if c.get("required", True) is not False]
    optional = [c for c in checks if c.get("required", True) is False]
    check_summary = []
    if not checks:
        inconclusive("no checks defined", "define at least one required check with expected/observed result")
    elif not required:
        inconclusive("no required checks defined", "mark at least one check as required")

    for c in required:
        name = str(c.get("name") or c.get("id") or "unnamed-check")
        p = _passed(c.get("passed"))
        check_summary.append({"name": name, "passed": p, "required": True})
        if p is False:
            reject(f"required check failed: {name}", f"explain or fix why '{name}' failed before re-submitting")
        elif p is None:
            inconclusive(f"required check not evaluated: {name}", f"run and record check '{name}' with evidence")
        elif not (c.get("expected") or c.get("observed") is not None):
            warnings.append(f"check '{name}' passed but has no expected/observed description")
    for c in optional:
        name = str(c.get("name") or c.get("id") or "unnamed-check")
        p = _passed(c.get("passed"))
        check_summary.append({"name": name, "passed": p, "required": False})
        if p is False:
            warnings.append(f"optional check failed: {name}")
        elif p is None:
            warnings.append(f"optional check not evaluated: {name}")

    control_summary = []
    if require_control and not controls:
        inconclusive("no control checks defined", "add a control (baseline / benign marker / second account) that should NOT show the effect")
    for c in controls:
        name = str(c.get("name") or c.get("id") or "unnamed-control")
        p = _passed(c.get("passed"))
        control_summary.append({"name": name, "passed": p})
        if p is False:
            reject(f"control failed: {name} (effect appeared in the control condition)", "inspect control evidence; the signal may be a false positive")
        elif p is None:
            inconclusive(f"control not evaluated: {name}", f"run and record control '{name}'")

    trials = finding.get("trials") or {}
    attempted = trials.get("attempted")
    consistent = trials.get("consistent")
    repeat_ok = False
    if not isinstance(trials, dict) or attempted is None or consistent is None:
        inconclusive("repeatability trials not recorded", f"repeat the test at least {min_trials} times and record trials.attempted/consistent")
    else:
        try:
            attempted_i, consistent_i = int(attempted), int(consistent)
            if attempted_i < min_trials:
                inconclusive(f"repeatability not met: only {attempted_i} trial(s), need at least {min_trials}",
                             "repeat the test in fresh requests/sessions")
            elif consistent_i != attempted_i:
                inconclusive(f"repeatability noisy: {consistent_i}/{attempted_i} consistent",
                             "make the effect deterministic or explain the noise; outcome stays inconclusive")
            elif consistent_i < min_trials:
                inconclusive("repeatability not met", "repeat the test")
            else:
                repeat_ok = True
        except Exception:
            inconclusive("trials values are not integers", "record trials.attempted and trials.consistent as integers")

    if finding.get("noise") is True or finding.get("unstable") is True:
        inconclusive("noise/instability flagged on the finding", "stabilise the test setup and re-run")

    blockers = finding.get("blockers") or finding.get("unresolved") or []
    if blockers:
        if isinstance(blockers, str):
            blockers = [blockers]
        for b in blockers:
            inconclusive(f"unresolved blocker: {b}", "resolve or explicitly park the blocker with evidence")

    ev_ids = _evidence_ids(finding)
    if not ev_ids:
        inconclusive("no evidence operation IDs referenced", "include op_### IDs from hackbot evidence in finding.evidence or checks")
    elif evidence_exists is not None:
        missing = [e for e in ev_ids if not evidence_exists(e)]
        if missing:
            inconclusive("evidence operation ID(s) not found in ledger: " + ", ".join(missing),
                         "reference existing operation IDs or record the evidence with hackbot")
    missing_ev_checks = []
    for c in required:
        name = str(c.get("name") or "unnamed-check")
        if _passed(c.get("passed")) is True:
            linked = []
            for key in ("evidence_ops", "evidence_op", "op_id", "operation_id"):
                v = c.get(key)
                if isinstance(v, list):
                    linked += [x for x in v if isinstance(x, str)]
                elif isinstance(v, str):
                    linked.append(v)
            if not linked and not any(OP_ID_RE.match(str(e)) for e in (c.get("evidence") or []) if isinstance(e, str)):
                missing_ev_checks.append(name)
    if missing_ev_checks and verdict == "confirmed":
        # Finding-level evidence can cover these, but note the gap clearly.
        warnings.append("required checks without their own evidence_ops: " + ", ".join(missing_ev_checks))

    return {
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "verdict": verdict,
        "reasons": reasons,
        "required_actions": required_actions,
        "warnings": warnings,
        "summary": {
            "required_checks": len(required),
            "required_passed": sum(1 for c in check_summary if c["required"] and c["passed"] is True),
            "optional_checks": len(optional),
            "controls": len(controls),
            "controls_passed": sum(1 for c in control_summary if c["passed"] is True),
            "trials_attempted": attempted,
            "trials_consistent": consistent,
            "repeatability_met": repeat_ok,
            "evidence_ops": ev_ids,
        },
        "checks": check_summary,
        "controls": control_summary,
    }
