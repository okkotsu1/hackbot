"""Coordinator loop: deterministic pipeline + bounded worker iterations.

The coordinator never lets one worker run unbounded: each iteration has one
mission, the loop tracks budgets, and it stops early when the target looks weak
(no new observations/hypotheses across iterations), when a blocker repeats, or
when the time/iteration budget is exhausted.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from . import hypotheses as hyp
from .agents import run_worker
from .config import read_json, utc_now, write_json
from .probes import list_observations, run_all_probes
from .recon import run_recon
from .report import build_report
from .validation import validate_candidates


def _load_state(target_dir: Path) -> dict:
    p = target_dir / "state.json"
    state = read_json(p, {}) or {}
    state.setdefault("counters", {})
    state.setdefault("history", [])
    state.setdefault("budget", {"max_iterations": 4, "time_limit_minutes": 90})
    return state


def _save_state(target_dir: Path, state: dict) -> None:
    state["updated_at"] = utc_now()
    write_json(target_dir / "state.json", state)


def seed_hypotheses(target_dir: Path) -> int:
    """Turn high-signal observations into open hypotheses (once per observation)."""
    added = 0
    existing = hyp.load(target_dir)
    known_titles = {(h.get("title"), h.get("surface")) for h in existing}
    for o in list_observations(target_dir):
        typ = o.get("type")
        title = None
        surface = o.get("url") or ""
        mechanism = ""
        test_plan = ""
        conf = "low"
        if typ == "reflection":
            param = o.get("param", "")
            ctxs = ", ".join(o.get("detail", {}).get("contexts", [])) or "encoded"
            title = f"Reflected input '{param}' ({ctxs}) may allow XSS/HTML injection"
            mechanism = f"Parameter '{param}' reflects in context: {ctxs}. Need execution proof in a real browser/parser with a passing control."
            test_plan = "Use reflect + payloads crafted for the exact context; verify script execution (browser/DOM) with control where marker is benign/escaped; at least 2 trials."
            conf = "medium" if "script_block" in ctxs or "attr_value" in ctxs else "low"
        elif typ == "cors":
            title = f"CORS may allow cross-origin read on {surface}"
            mechanism = "Preflight reflected an arbitrary Origin. Check credentials/ACAO on actual authenticated GET, and whether sensitive data is readable cross-origin."
            test_plan = "Send authenticated GET with external Origin and compare ACAO/ACAC; control with a non-reflected Origin; verify sensitive data in body."
            conf = "medium"
        elif typ in ("tainted_html_sink", "tainted_attribute_sink", "tainted_navigation_sink", "tainted_code_exec_sink"):
            obs_id = o.get("id")
            title = f"postMessage data may reach {o.get('detail', {}).get('sink')} ({o.get('detail', {}).get('taint_source', '')})"
            mechanism = f"AST observation {obs_id}: {o.get('title', '')}. Confirm live message handler and runtime reachability."
            test_plan = "Locate live page including the handler script, send crafted postMessage from an attacker-controlled origin/window, verify sink execution with control message."
            conf = "medium"
        elif typ == "postmessage_listener" and o.get("severity") in ("high-lead", "lead"):
            title = f"postMessage listener may lack origin validation at {o.get('url', '')}"
            mechanism = "AST listener check. Need live handler + sink that does something security-relevant."
            test_plan = "Confirm handler is loaded on target origin; test cross-origin message effect with control (wrong origin) if a sink exists."
            conf = "low"
        elif typ == "secret":
            title = f"Candidate secret in client JS: {o.get('detail', {}).get('kind')} ({o.get('detail', {}).get('masked')})"
            mechanism = "Client-exposed secret candidate; validity and impact must be verified within program rules (no unauthorized use)."
            test_plan = "Validate whether key is real and scoped to target; check program rules for key validation; do not abuse beyond permitted proof."
            conf = "low"
        if not title or (title, surface) in known_titles:
            continue
        h = hyp.add_hypothesis(
            target_dir, title, surface=surface, mechanism=mechanism, test_plan=test_plan,
            confidence=conf, evidence_for=[str(o.get("op_id") or o.get("id"))], next_probe=test_plan.split(".")[0],
        )
        known_titles.add((title, surface))
        added += 1
        # link observation -> hypothesis
        obs_path = target_dir / "findings" / "observations.json"
        obs_all = read_json(obs_path, []) or []
        for item in obs_all:
            if item.get("id") == o.get("id") and item.get("type") == typ:
                item.setdefault("hypothesis_ids", [])
                if h["id"] not in item["hypothesis_ids"]:
                    item["hypothesis_ids"].append(h["id"])
        write_json(obs_path, obs_all)
    return added


def _choose_mission(target_dir: Path, state: dict) -> dict:
    """Pick the single next mission."""
    hyps = hyp.load(target_dir)
    open_hyps = [h for h in hyps if h.get("status") in ("open", "in_progress")]
    attempts = state.setdefault("mission_attempts", {})
    open_hyps.sort(key=lambda h: ({"high": 0, "medium": 1, "low": 2}.get(h.get("confidence", "low"), 3), attempts.get(h["id"], 0), h["id"]))
    if open_hyps:
        h = open_hyps[0]
        return {
            "role": "exploiter",
            "hypothesis_id": h["id"],
            "mission": (
                f"Work ONLY hypothesis {h['id']}: {h['title']}. Test plan: {h.get('test_plan', '')}. "
                "Try the most direct safe test first. If it fails, inspect the evidence and try one different mechanism; "
                "if the hypothesis is wrong or blocked, update it with evidence (status rejected/blocked) and explain why. "
                "If you confirm an effect, write a candidate finding JSON under findings/candidates/ with checks, controls, "
                "trials, evidence op IDs and cvss vector, then run `hackbot validate`."
            ),
        }
    # no open hypotheses: check JS gaps, then recon
    js_report = read_json(target_dir / "js-report.json", {}) or {}
    if js_report and js_report.get("status") in ("partial", "failed"):
        return {
            "role": "js",
            "mission": (
                "The JS AST report is partial/failed. Close the coverage gaps first: read js-report.json gaps, fetch missing "
                "in-scope external scripts with `hackbot js --url <url>` or manually review failed syntax, then create "
                "hypotheses from confirmed AST leads. Do not guess about unloaded scripts."
            ),
        }
    if not (target_dir / "recon" / "site-map.json").exists():
        return {"role": "recon", "mission": "Initial recon has not been run; run `hackbot recon` and map the app."}
    return {
        "role": "recon",
        "mission": (
            "No open hypotheses remain. Expand attack surface: enumerate authenticated-only and JS-referenced routes, "
            "business workflows, forms and API parameters that the crawl missed. Add new hypotheses only from observed facts."
        ),
    }


def _snapshot(target_dir: Path) -> dict:
    hyps = hyp.load(target_dir)
    obs = list_observations(target_dir)
    ops_dir = target_dir / "evidence" / "ops"
    ops = len(list(ops_dir.glob("op_*.json"))) if ops_dir.exists() else 0
    return {
        "observations": len(obs),
        "hypotheses": len(hyps),
        "open": sum(1 for h in hyps if h.get("status") == "open"),
        "blocked": sum(1 for h in hyps if h.get("status") == "blocked"),
        "rejected": sum(1 for h in hyps if h.get("status") == "rejected"),
        "confirmed": sum(1 for h in hyps if h.get("status") == "confirmed"),
        "ops": ops,
        "flags": len(read_json(target_dir / "findings" / "flags.json", []) or []),
    }


def run_loop(
    target_dir: Path,
    session,
    *,
    max_iterations: int | None = None,
    time_limit_minutes: float | None = None,
    backend: str = "none",
    worker_timeout: int = 900,
    max_reflect: int = 12,
    force_recon: bool = False,
) -> dict:
    target_dir = Path(target_dir)
    state = _load_state(target_dir)
    budget = state.setdefault("budget", {})
    if max_iterations is not None:
        budget["max_iterations"] = int(max_iterations)
    if time_limit_minutes is not None:
        budget["time_limit_minutes"] = float(time_limit_minutes)
    max_iter = int(budget.get("max_iterations", 4))
    time_limit = float(budget.get("time_limit_minutes", 90))
    started = time.monotonic()
    state["phase"] = "loop"
    state["last_loop_started_at"] = utc_now()
    _save_state(target_dir, state)
    store = session.store
    store.trace("loop_start", {"max_iterations": max_iter, "time_limit_minutes": time_limit, "backend": backend})

    # ---- deterministic pipeline (once per loop run unless forced) --------
    pipeline = state.setdefault("pipeline", {})
    summary: dict[str, Any] = {"phases": {}, "iterations": []}
    if force_recon or not (target_dir / "recon" / "site-map.json").exists() or not pipeline.get("recon_done"):
        r = run_recon(session, target_dir)
        pipeline["recon_done"] = True
        pipeline["recon_at"] = utc_now()
        summary["phases"]["recon"] = r
        _save_state(target_dir, state)
    if not pipeline.get("probes_done"):
        p = run_all_probes(session, target_dir, max_reflect=max_reflect)
        pipeline["probes_done"] = True
        pipeline["probes_at"] = utc_now()
        summary["phases"]["probes"] = {"tests": p["reflect"]["tests"], "reflections": p["reflect"]["reflections"]}
        _save_state(target_dir, state)
    seeded = seed_hypotheses(target_dir)
    summary["phases"]["seeded_hypotheses"] = seeded

    stale_iterations = 0
    stop_reason = "max_iterations"
    prev = _snapshot(target_dir)
    for it in range(1, max_iter + 1):
        elapsed_min = (time.monotonic() - started) / 60.0
        if elapsed_min >= time_limit:
            stop_reason = f"time_limit_reached ({time_limit} min)"
            break
        mission = _choose_mission(target_dir, state)
        state.setdefault("mission_attempts", {})
        if mission.get("hypothesis_id"):
            state["mission_attempts"][mission["hypothesis_id"]] = state["mission_attempts"].get(mission["hypothesis_id"], 0) + 1
        # mark hypothesis in progress if an agent backend is actually going to work on it
        if mission.get("hypothesis_id") and backend not in ("none", ""):
            try:
                hyp.update_hypothesis(target_dir, mission["hypothesis_id"], status="in_progress",
                                      note=f"Assigned to {mission['role']} worker (iteration {it})")
            except SystemExit:
                pass
        remaining_timeout = int(max(30, (time_limit - elapsed_min) * 60))
        w = run_worker(
            target_dir, mission["role"], mission=mission.get("mission", ""),
            hypothesis_id=mission.get("hypothesis_id"), backend=backend,
            timeout=min(worker_timeout, remaining_timeout), session=session,
        )
        # deterministic post-processing after worker: validate candidates, seed hypotheses, report
        val_results = validate_candidates(target_dir, save=True) if backend not in ("none", "") else []
        seeded_now = seed_hypotheses(target_dir)
        snap = _snapshot(target_dir)
        changed = (snap["ops"] != prev["ops"] or snap["hypotheses"] != prev["hypotheses"] or snap["flags"] != prev["flags"])
        entry = {
            "iteration": it,
            "at": utc_now(),
            "elapsed_minutes": round((time.monotonic() - started) / 60.0, 2),
            "mission": {"role": mission["role"], "hypothesis_id": mission.get("hypothesis_id")},
            "worker": {k: w.get(k) for k in ("backend", "status", "packet", "transcript", "note", "exit_code")},
            "validations": [{"verdict": v.get("verdict"), "title": v.get("title"), "reasons": v.get("reasons", [])[:4]} for v in val_results],
            "seeded_hypotheses": seeded_now,
            "snapshot": snap,
            "changed": changed,
        }
        summary["iterations"].append(entry)
        state["history"].append({"at": entry["at"], "phase": "loop", "iteration": it, "role": mission["role"],
                                 "hypothesis_id": mission.get("hypothesis_id"), "worker_status": w.get("status"),
                                 "snapshot": snap})
        state["counters"]["iterations"] = (state["counters"].get("iterations") or 0) + 1
        _save_state(target_dir, state)
        prev = snap
        if backend in ("none", ""):
            # deterministic-only mode: one pass to produce packets/hypotheses, then hand off
            stop_reason = "awaiting_agent_backend (prompt packets generated)"
            break
        if w.get("status") in ("backend_missing", "backend_error", "unknown_backend"):
            stop_reason = f"worker backend unavailable: {w.get('status')}"
            break
        if not changed:
            stale_iterations += 1
            if stale_iterations >= 2:
                stop_reason = "early_stop_stalled (two iterations with no new operations/hypotheses)"
                break
        else:
            stale_iterations = 0
        if snap["flags"] and (target_dir / "scope.json").exists() and read_json(target_dir / "scope.json", {}).get("variant") == "blackbox-arena":
            # CTF: flags may unlock the next rung; continue (do not stop) unless budget ends
            pass
    else:
        stop_reason = "max_iterations"

    # final validation + report
    summary["final_validations"] = [{"verdict": v.get("verdict"), "title": v.get("title")} for v in validate_candidates(target_dir, save=True)]
    summary["report"] = build_report(target_dir)
    state["phase"] = "loop_done"
    state["stop_reason"] = stop_reason
    state["last_loop_finished_at"] = utc_now()
    state["last_snapshot"] = _snapshot(target_dir)
    _save_state(target_dir, state)
    summary.update({"stop_reason": stop_reason, "elapsed_minutes": round((time.monotonic() - started) / 60.0, 2),
                    "final_snapshot": state["last_snapshot"]})
    write_json(target_dir / "logs" / "last-loop.json", summary)
    store.record_tool(
        "loop",
        f"loop finished: {stop_reason}; snapshot={state['last_snapshot']}",
        data={"stop_reason": stop_reason, "iterations": len(summary["iterations"]), "snapshot": state["last_snapshot"]},
        artifacts=["logs/last-loop.json", "report/REPORT.md"], tags=["loop"],
    )
    store.trace("loop_end", {"stop_reason": stop_reason, "snapshot": state["last_snapshot"]})
    return summary
