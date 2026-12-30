import json

from hackbot.analysis.authz import evaluate_matrix, render_markdown
from hackbot.analysis.diff import compare_responses


def test_json_diff_ignores_dynamic_fields_and_records_exclusions():
    a = {"id": 1, "name": "alice", "timestamp": "2026-01-01", "meta": {"request_id": "abc", "role": "user"}}
    b = {"id": 1, "name": "alice", "timestamp": "2026-01-02", "meta": {"request_id": "def", "role": "user"}}
    r = compare_responses(json.dumps(a), json.dumps(b))
    assert r["identical"] is True
    assert r["mode"] == "json"
    excluded = {e["path"] for e in r["excluded_fields"]}
    assert "timestamp" in excluded and "meta.request_id" in excluded
    assert all(e["reason"] == "dynamic-field" for e in r["excluded_fields"])


def test_json_diff_reports_real_changes():
    a = {"role": "user", "items": [1, 2]}
    b = {"role": "admin", "items": [1, 2, 3]}
    r = compare_responses(json.dumps(a), json.dumps(b))
    assert not r["identical"]
    changes = {(d["path"], d["change"]) for d in r["differences"]}
    assert ("role", "changed") in changes
    assert ("items", "list_length") in changes
    assert ("items[2]", "added") in changes


def test_user_ignore_fields():
    a = {"id": 1, "debug": "x"}
    b = {"id": 1, "debug": "y"}
    r = compare_responses(json.dumps(a), json.dumps(b), ignore_fields=["debug"], default_ignore=False)
    assert r["identical"]
    assert r["excluded_fields"][0]["reason"] == "user-ignored"


def test_text_diff_and_ignore_patterns():
    r = compare_responses("line1\nnonce: abc\nline3", "line1\nnonce: def\nline3")
    assert not r["identical"]
    r2 = compare_responses("line1\nnonce: abc\nline3", "line1\nnonce: def\nline3", ignore_line_patterns=[r"nonce:"])
    assert r2["identical"] and r2["excluded_lines"] == 2
    assert r2["mode"] == "text"


def _matrix():
    return {
        "feature": "Projects",
        "roles": ["anonymous", "user_a", "user_b", "admin"],
        "expectations": [
            {"action": "GET /projects/1", "anonymous": "deny", "user_a": "allow", "user_b": "deny", "admin": "allow"},
            {"action": "DELETE /projects/1", "anonymous": "deny", "user_a": "allow", "user_b": "deny", "admin": "allow"},
        ],
        "observations": [
            {"action": "GET /projects/1", "role": "anonymous", "observed": "deny", "op_id": "op_001"},
            {"action": "GET /projects/1", "role": "user_a", "observed": "allow", "op_id": "op_002"},
            {"action": "GET /projects/1", "role": "user_b", "observed": "allow", "op_id": "op_003"},
            {"action": "GET /projects/1", "role": "admin", "observed": "allow", "op_id": "op_004"},
        ],
    }


def test_authz_detects_bypass_candidate_and_incomplete():
    r = evaluate_matrix(_matrix())
    assert r["verdict"] == "broken_access_control_suspected"
    bypass = r["bypass_candidates"]
    assert len(bypass) == 1 and bypass[0]["role"] == "user_b" and bypass[0]["op_id"] == "op_003"
    assert bypass[0]["requires_validation"] is True
    # DELETE rows untested -> incomplete cells exist even with bypass
    assert r["summary"]["untested_or_unclear"] > 0
    md = render_markdown(r)
    assert "BYPASS?" in md and "op_003" in md


def test_authz_no_mismatch_when_complete():
    m = _matrix()
    m["expectations"] = [m["expectations"][0]]
    m["observations"][2]["observed"] = "deny"
    r = evaluate_matrix(m)
    assert r["verdict"] == "no_mismatch_observed"
    assert r["summary"]["bypass_suspected"] == 0


def test_authz_question_and_na_and_unexpected_deny():
    r = evaluate_matrix({
        "feature": "X", "roles": ["a", "b"],
        "expectations": [{"action": "act", "a": "question", "b": "n/a"}],
        "observations": [],
    })
    statuses = {c["role"]: c["status"] for c in r["cells"]}
    assert statuses == {"a": "question_unresolved", "b": "not_applicable"}
    assert r["verdict"] == "incomplete"


def test_authz_unknown_observations_recorded():
    r = evaluate_matrix({
        "feature": "X", "roles": ["a"], "expectations": [{"action": "act", "a": "allow"}],
        "observations": [{"action": "other", "role": "a", "observed": "allow", "op_id": "op_009"}],
    })
    assert len(r["unknown_observations"]) == 1
