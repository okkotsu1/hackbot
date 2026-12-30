import pytest

from hackbot.scope import ScopeError, ScopeGuard, _parse_pattern


def _guard(**scope_overrides):
    scope = {
        "in_scope": ["https://example.com", "https://*.example.org:8443", "example.net", "/api/"],
        "out_of_scope": ["https://example.com/logout", "*/admin", "https://evil.example.org"],
        "allowed_methods": ["GET", "POST"],
        "max_rps": 0,
        "max_requests": 3,
        "allow_private_ips": False,
    }
    state_path = scope_overrides.pop("state_path", None)
    scope.update(scope_overrides)
    return ScopeGuard(scope, state_path=state_path, resolver=lambda host: ["93.184.216.34"])


def test_empty_in_scope_refuses_everything():
    with pytest.raises(ScopeError):
        ScopeGuard({"in_scope": []})


def test_exact_host_any_path_and_scheme_restriction():
    g = _guard()
    assert g.is_allowed("https://example.com/anything", resolve=False)
    assert not g.is_allowed("http://example.com/anything", resolve=False)  # scheme pinned in scope pattern
    assert not g.is_allowed("https://notexample.com/", resolve=False)


def test_wildcard_subdomain_and_port():
    g = _guard()
    assert g.is_allowed("https://api.example.org:8443/v1", resolve=False)
    assert not g.is_allowed("https://example.org:8443/v1", resolve=False)  # apex not matched by *.example.org
    assert not g.is_allowed("https://a.b.example.org:8443/v1", resolve=False)  # multi-level not matched
    assert not g.is_allowed("https://api.example.org/v1", resolve=False)  # wrong port


def test_host_only_pattern_any_scheme():
    g = _guard()
    assert g.is_allowed("http://example.net/x", resolve=False)
    assert g.is_allowed("https://example.net/x", resolve=False)


def test_path_prefix_pattern():
    g = _guard()
    assert g.is_allowed("https://other.test/api/users", resolve=False)
    assert not g.is_allowed("https://other.test/other", resolve=False)


def test_exclusions_deny_over_allow():
    g = _guard()
    d = g.decision("https://example.com/logout", resolve=False)
    assert not d["allowed"] and "exclusion" in d["reason"]
    assert not g.is_allowed("https://example.com/admin/users", resolve=False)
    assert not g.is_allowed("https://evil.example.org/x", resolve=False)


def test_method_allowlist():
    g = _guard()
    assert g.is_allowed("https://example.com/", "GET", resolve=False)
    d = g.decision("https://example.com/", "DELETE", resolve=False)
    assert not d["allowed"] and "method" in d["reason"]


def test_private_ip_blocked_when_not_allowed():
    g = ScopeGuard({"in_scope": ["http://internal.test"], "allow_private_ips": False, "max_rps": 0},
                   resolver=lambda host: ["127.0.0.1"])
    d = g.decision("http://internal.test/")
    assert not d["allowed"] and "non-public" in d["reason"]
    g2 = ScopeGuard({"in_scope": ["http://internal.test"], "allow_private_ips": True, "max_rps": 0},
                    resolver=lambda host: ["127.0.0.1"])
    assert g2.decision("http://internal.test/")["allowed"]


def test_dns_rebinding_mixed_ips_blocks_if_any_forbidden():
    g = ScopeGuard({"in_scope": ["http://mixed.test"], "allow_private_ips": False, "max_rps": 0},
                   resolver=lambda host: ["93.184.216.34", "169.254.169.254"])
    assert not g.decision("http://mixed.test/")["allowed"]


def test_budget_and_consume_counts_requests(tmp_path):
    g = _guard(state_path=tmp_path / "state.json")
    assert g.remaining() == 3
    for _ in range(3):
        g.consume("https://example.com/", "GET")
    d = g.decision("https://example.com/", "GET", resolve=False)
    assert not d["allowed"] and "budget" in d["reason"]
    # persisted across guard instances
    g2 = _guard(state_path=tmp_path / "state.json")
    assert g2.requests_used == 3 and not g2.is_allowed("https://example.com/", resolve=False)


def test_scope_error_raised_on_check():
    g = _guard()
    with pytest.raises(ScopeError):
        g.check("https://nope.test/", resolve=False)


def test_parse_pattern_variants():
    p = _parse_pattern("https://*.example.com:8443/api/")
    assert p["scheme"] == "https" and p["host"] == "*.example.com" and p["port"] == 8443 and p["path"] == "/api/"
    p = _parse_pattern("/logout")
    assert p["host"] == "*" and p["path"] == "/logout"
