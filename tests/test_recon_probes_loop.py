import json
from pathlib import Path

import pytest

from hackbot.evidence import EvidenceStore
from hackbot.http import HttpSession
from hackbot.loop import run_loop
from hackbot.probes import list_observations, run_all_probes, run_reflection_probe
from hackbot.recon import run_recon
from hackbot.scope import ScopeGuard
from hackbot.validation import validate_file

HAS_NODE_DEPS = Path(__file__).resolve().parent.parent.joinpath(
    "tools", "js_ast_analyzer", "node_modules", "@babel", "parser").exists()


def _session(tdir):
    scope = json.loads((tdir / "scope.json").read_text(encoding="utf-8"))
    guard = ScopeGuard(scope, state_path=tdir / "state.json")
    return HttpSession(guard, EvidenceStore(tdir), tdir)


@pytest.mark.skipif(not HAS_NODE_DEPS, reason="Babel deps not installed")
def test_recon_crawls_saves_js_runs_ast_and_builds_maps(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    res = run_recon(s, tdir, max_pages=10, max_depth=2)
    assert res["pages"] >= 2  # / and /page2 linked from it
    assert res["js_saved"] >= 1
    assert res["forms"] >= 1
    smap = json.loads((tdir / "recon" / "site-map.json").read_text(encoding="utf-8"))
    urls = {p["url"] for p in smap["pages"]}
    assert server + "/" in urls
    endpoints = json.loads((tdir / "recon" / "endpoints.json").read_text(encoding="utf-8"))["endpoints"]
    ep_urls = {e["url"] for e in endpoints}
    assert server + "/api/users/42" in ep_urls
    assert server + "/api/inline" in ep_urls
    # robots fetched, disallow path added as endpoint
    assert any(e["path"] == "/secret-area" for e in endpoints)
    fp = json.loads((tdir / "recon" / "fingerprint.json").read_text(encoding="utf-8"))
    assert isinstance(fp["hints"], dict)
    assert "powered-by:UnitFramework" in fp["hints"]
    assert "php" in fp["hints"]  # from the second Set-Cookie header
    assert any(k.startswith("server:") for k in fp["hints"])
    root_page = next(p for p in smap["pages"] if p["url"] == server + "/")
    assert {c["name"] for c in root_page["cookies"]} == {"sid", "phpsessid"}
    # JS AST report exists, .html inline scripts parsed, external script gap listed
    report = json.loads((tdir / "js-report.json").read_text(encoding="utf-8"))
    assert report["tool"] == "js_ast_analyzer"
    kinds = {Path(f["path"]).name: f for f in report["files"]}
    app_js = next((f for name, f in kinds.items() if name.endswith("_app.js")), None)
    assert app_js is not None and app_js["status"] == "checked"
    html_files = [f for f in report["files"] if f["kind"] == "html"]
    assert html_files and any(f["status"] == "partial" and "/static/app.js" in f["external_scripts"] for f in html_files)
    types = {o["type"] for o in report["observations"]}
    assert "postmessage_listener" in types and "tainted_html_sink" in types and "network_url" in types
    assert (tdir / "js-report.md").exists()
    # summary records operation IDs
    summary = (tdir / "recon" / "SUMMARY.md").read_text(encoding="utf-8")
    assert "op_001" in summary


@pytest.mark.skipif(not HAS_NODE_DEPS, reason="Babel deps not installed")
def test_reflection_and_headers_probes_create_observations(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    run_recon(s, tdir, max_pages=10, max_depth=2)
    refl = run_reflection_probe(s, tdir, max_tests=10)
    assert refl["tests"] > 0
    found_params = {(r["url"], r["param"]) for r in refl["results"] if r.get("found")}
    assert any(u.endswith("/page2") and p == "q" for u, p in found_params)
    assert any(u.endswith("/search") and p == "q" for u, p in found_params)
    obs = list_observations(tdir)
    assert any(o["type"] == "reflection" and "attr_value" in o["detail"]["contexts"] for o in obs)
    hdr = run_all_probes(s, tdir, max_reflect=2)["headers"]
    res0 = hdr["results"][0]
    assert "x-content-type-options" in res0["missing_security_headers"]
    assert res0["cors"]["reflects_arbitrary_origin"] is True
    obs = list_observations(tdir)
    assert any(o["type"] == "cors" for o in obs)
    assert any(o["type"] == "cookie-flags" for o in obs)


@pytest.mark.skipif(not HAS_NODE_DEPS, reason="Babel deps not installed")
def test_loop_without_backend_seeds_hypotheses_writes_packet_report(tdir_factory, server, tmp_path):
    tdir = tdir_factory(server)
    # copy target templates so worker packet has a brief
    from hackbot.config import write_json
    from hackbot.target import TEMPLATE_DIR, _render_template

    vals = {"TARGET_NAME": "test", "START_URL": server + "/", "PROGRAM": "unit-test", "RULES_URL": "http://x",
            "RULES_CHECKED_AT": "2026-01-01", "SCOPE_PATTERNS": server, "EXCLUSIONS": "/logout", "VARIANT": "bugbounty",
            "SCOPE_NOTE": "test", "AUTOMATION_RULES": "low", "ACCOUNTS": "- a\n- b", "FLAG_REGEX": "BBCTF", "DATE": "2026-01-01",
            "MAX_RPS": "0", "MAX_REQUESTS": "500"}
    (tdir / "CLAUDE.md").write_text(_render_template("CLAUDE.md", vals), encoding="utf-8")
    (tdir / "NOTES.md").write_text(_render_template("NOTES.md", vals), encoding="utf-8")
    (tdir / "APPLICATION.md").write_text(_render_template("APPLICATION.md", vals), encoding="utf-8")
    write_json(tdir / "hypotheses.json", [])
    write_json(tdir / "findings" / "index.json", {"findings": []})

    s = _session(tdir)
    res = run_loop(tdir, s, max_iterations=2, time_limit_minutes=5, backend="none")
    assert "awaiting_agent_backend" in res["stop_reason"]
    assert res["phases"]["recon"]["pages"] >= 2
    assert res["phases"]["seeded_hypotheses"] > 0
    hyps = json.loads((tdir / "hypotheses.json").read_text(encoding="utf-8"))
    assert len(hyps) > 0 and all(h["status"] == "open" for h in hyps)
    assert any("Reflected" in h["title"] for h in hyps)
    # prompt packet generated for first mission
    assert res["iterations"] and res["iterations"][0]["mission"]["role"] == "exploiter"
    packet = Path(res["iterations"][0]["worker"]["packet"])
    assert packet.exists()
    text = packet.read_text(encoding="utf-8")
    assert "Hard rules" in text and "ScopeGuard" in text and "op_###" in text
    assert "2 competing explanations" in text and "2 tested mechanisms" in text
    assert "hackbot keepalive" in text
    # report exists and pending/validated sections present
    report_md = (tdir / "report" / "REPORT.md").read_text(encoding="utf-8")
    assert "Validated findings" in report_md and "No validated findings yet" in report_md
    assert (tdir / "logs" / "last-loop.json").exists()
    state = json.loads((tdir / "state.json").read_text(encoding="utf-8"))
    assert state["phase"] == "loop_done" and state["stop_reason"].startswith("awaiting_agent")


def test_validate_file_confirms_and_indexes(tdir_factory, server):
    from hackbot.config import write_json

    tdir = tdir_factory(server)
    dup = EvidenceStore(tdir).record_tool("seed", "seed evidence")
    cand = {
        "id": "f_001", "title": "Example finding", "class": "xss", "summary": "s", "impact": "i",
        "reproduction": ["step 1"], "remediation": "fix",
        "evidence": [dup["id"]],
        "checks": [{"name": "c1", "expected": "e", "observed": "o", "passed": True, "evidence_ops": [dup["id"]]}],
        "controls": [{"name": "ctrl", "expected": "e", "observed": "o", "passed": True, "evidence_ops": [dup["id"]]}],
        "trials": {"attempted": 2, "consistent": 2},
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    }
    p = tdir / "findings" / "candidates" / "f_001.json"
    write_json(p, cand)
    res = validate_file(tdir, p, save=True)
    assert res["verdict"] == "confirmed"
    assert res["cvss"]["base_score"] == 6.1
    assert (tdir / "findings" / "f_001.json").exists()
    idx = json.loads((tdir / "findings" / "index.json").read_text(encoding="utf-8"))
    assert idx["findings"][0]["id"] == "f_001"

    from hackbot.report import build_report

    rep = build_report(tdir)
    assert rep["confirmed"] == 1
    md = (tdir / "report" / "REPORT.md").read_text(encoding="utf-8")
    assert "Example finding" in md and "6.1" in md and "ctrl" in md


def test_validate_file_rejects_bad_evidence_and_cvss(tdir_factory, server):
    from hackbot.config import write_json

    tdir = tdir_factory(server)
    cand = {
        "id": "f_002", "title": "Bad", "evidence": ["op_999"],
        "checks": [{"name": "c1", "passed": True}],
        "controls": [{"name": "ctrl", "passed": True}],
        "trials": {"attempted": 2, "consistent": 2},
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }
    p = tdir / "findings" / "candidates" / "f_002.json"
    write_json(p, cand)
    res = validate_file(tdir, p, save=True)
    assert res["verdict"] == "inconclusive"
    assert any("not found in ledger" in r for r in res["reasons"])
    assert not (tdir / "findings" / "f_002.json").exists()

def test_js_observation_url_requires_url_observation_type():
    from hackbot.recon import _js_observation_target

    assert _js_observation_target({"type": "api_path", "detail": {"path": "/api/x"}}) == "/api/x"
    assert _js_observation_target({"type": "network_url", "detail": {"url": "https://x.test/y"}}) == "https://x.test/y"
    assert _js_observation_target({"type": "secret", "detail": {"url": "https://should-not-be-endpoint.test/"}}) is None
    assert _js_observation_target({"type": "api_path", "detail": {"path": "relative"}}) is None


def test_keepalive_pings_respects_scope_and_records_ops(tdir_factory, server):
    from hackbot.keepalive import run_keepalive

    tdir = tdir_factory(server)
    s = _session(tdir)
    seen = []
    res = run_keepalive(s, tdir, url="/api/data", interval=0, max_pings=2, on_ping=seen.append)
    assert res["stop_reason"] == "max_pings" and res["pings"] == 2
    assert [x["status"] for x in seen] == [200, 200]
    ops = s.store.all_ops()
    http_ops = [o for o in ops if o.get("kind") == "http"]
    assert len(http_ops) == 2 and all("keepalive" in o.get("tags", []) for o in http_ops)
    assert any(o.get("kind") == "tool" and o.get("action") == "keepalive" for o in ops)

    blocked = run_keepalive(s, tdir, url="/logout", interval=0, max_pings=1)
    assert blocked["stop_reason"] == "scope_blocked"
    assert blocked["results"][0]["op_id"] is None
