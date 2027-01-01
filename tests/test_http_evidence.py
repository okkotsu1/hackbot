import json

from hackbot.evidence import EvidenceStore, scrub_text
from hackbot.http import HttpSession
from hackbot.scope import ScopeGuard


def _session(tdir, **scope_overrides):
    scope = json.loads((tdir / "scope.json").read_text(encoding="utf-8"))
    scope.update(scope_overrides)
    guard = ScopeGuard(scope, state_path=tdir / "state.json")
    store = EvidenceStore(tdir)
    return HttpSession(guard, store, tdir)


def test_request_records_op_redacts_headers_and_keeps_raw(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    rec = s.post(server + "/echo", headers={"Authorization": "Bearer supersecret-token-value-123", "Cookie": "sid=abcd1234efgh"},
                 json={"a": 1}, tags=["test"], note="unit")
    assert rec.status == 200 and rec.op_id == "op_001"
    op = s.store.load("op_001")
    assert op["request"]["headers"]["Authorization"].startswith("<redacted")
    assert "supersecret" not in json.dumps(op)
    raw = s.store.raw_request("op_001")
    assert raw["headers"]["Authorization"] == "Bearer supersecret-token-value-123"
    # echo shows server got the real header
    assert "supersecret-token-value-123" in rec.text
    assert (tdir / "evidence" / "raw" / "op_001.body").exists()
    index = (tdir / "evidence" / "ops" / "INDEX.md").read_text(encoding="utf-8")
    assert "| op_001 |" in index
    trace = (tdir / "logs" / "trace.jsonl").read_text(encoding="utf-8").splitlines()
    assert any(json.loads(x)["op_id"] == "op_001" for x in trace)


def test_flags_are_captured_with_op_id(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    rec = s.get(server + "/flag")
    assert rec.status == 200
    flags = json.loads((tdir / "findings" / "flags.json").read_text(encoding="utf-8"))
    assert flags[0]["flag"] == "BBCTF{test_flag_123}"
    assert flags[0]["op_id"] == rec.op_id
    # no duplicate on repeat
    s.get(server + "/flag")
    flags = json.loads((tdir / "findings" / "flags.json").read_text(encoding="utf-8"))
    assert len(flags) == 1


def test_in_scope_redirect_followed_and_recorded(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    rec = s.get(server + "/redirect-in")
    assert rec.status == 200 and "Result: redir" in rec.text
    assert len(rec.history) == 1 and rec.history[0]["status"] == 302
    op = s.store.load(rec.op_id)
    assert len(op["redirects"]) == 1


def test_out_of_scope_redirect_is_blocked(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    rec = s.get(server + "/redirect-out")
    assert rec.status == 302 and rec.error and "redirect blocked" in rec.error
    assert rec.history[0]["blocked"]
    assert "not-in-scope" not in rec.url


def test_out_of_scope_url_never_sent(tdir_factory, server):
    from hackbot.scope import ScopeError

    tdir = tdir_factory(server)
    s = _session(tdir, out_of_scope=["/logout"])
    try:
        s.get(server + "/logout")
        assert False, "expected scope error"
    except ScopeError:
        pass
    assert s.guard.requests_used == 0
    try:
        s.get("https://not-in-scope.example/")
        assert False, "expected scope error"
    except ScopeError:
        pass


def test_budget_blocks_after_limit(tdir_factory, server):
    import pytest

    from hackbot.scope import ScopeError

    tdir = tdir_factory(server)
    s = _session(tdir, max_requests=2)
    assert s.get(server + "/").status == 200
    assert s.get(server + "/api/data").status == 200
    with pytest.raises(ScopeError) as exc:
        s.get(server + "/")
    assert "budget" in str(exc.value)
    assert s.guard.requests_used == 2


def test_replay_uses_saved_raw_request(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    first = s.post(server + "/echo", json={"x": "y"})
    second = s.replay(first.op_id)
    assert second.status == 200 and second.op_id != first.op_id
    assert json.loads(second.text)["echo"] == '{"x": "y"}'


def test_scrub_text_redacts_secrets():
    text = "Authorization: Bearer abcdef1234567890abcdef Cookie: sid=topsecretvalue123"
    out = scrub_text(text)
    assert "abcdef1234567890abcdef" not in out
    assert "topsecretvalue123" not in out

def test_duplicate_set_cookie_headers_are_preserved_and_redacted(tdir_factory, server):
    tdir = tdir_factory(server)
    s = _session(tdir)
    rec = s.get(server + "/")
    assert len(rec.set_cookies) == 2
    assert {c.split("=", 1)[0] for c in rec.set_cookies} == {"sid", "phpsessid"}
    assert rec.headers.get("Set-Cookie")
    op = s.store.load(rec.op_id)
    assert len(op["response"]["set_cookies"]) == 2
    assert all(v.startswith("<redacted") for v in op["response"]["set_cookies"])
    assert "supersecretphpsess" not in json.dumps(op)
