from hackbot.analysis.reflect import classify_reflection

M = "hbref1234"


def test_html_text_reflection():
    html = f"<html><body><p>You searched for {M}</p></body></html>"
    r = classify_reflection(html, M, "text/html")
    assert r["found"] and not r["encoded"]
    assert r["occurrences"][0]["context"] == "html_text"


def test_attribute_reflection_records_attr_and_quote():
    html = f'<div class="result" data-q="{M}">x</div>'
    r = classify_reflection(html, M, "text/html")
    occ = r["occurrences"][0]
    assert occ["context"] == "attr_value"
    assert occ["attr"] == "data-q" and occ["quote"] == '"'
    assert occ["dangerous_attr"] is False


def test_dangerous_event_attr_flagged():
    html = f'<img src=x onerror="{M}">'
    occ = classify_reflection(html, M, "text/html")["occurrences"][0]
    assert occ["event_attr"] is True and occ["dangerous_attr"] is True


def test_unquoted_attr_value():
    html = f"<div data-x={M}></div>"
    occ = classify_reflection(html, M, "text/html")["occurrences"][0]
    assert occ["context"] == "attr_value_unquoted" and occ["quote"] == "unquoted"


def test_script_block_and_after_script():
    html = f"<script>var a = '{M}';</script><p>{M}</p>"
    occs = classify_reflection(html, M, "text/html")["occurrences"]
    assert [o["context"] for o in occs] == ["script_block", "html_text"]


def test_comment_context():
    html = f"<!-- token {M} --><div>{M}</div>"
    occs = classify_reflection(html, M, "text/html")["occurrences"]
    assert [o["context"] for o in occs] == ["html_comment", "html_text"]


def test_tag_context_and_rcdata():
    html = f"<div {M}><title>{M}</title></div>"
    occs = classify_reflection(html, M, "text/html")["occurrences"]
    ctxs = [o["context"] for o in occs]
    assert "tag" in ctxs and "title_rcdata" in ctxs


def test_script_with_attributes_and_nested_quotes():
    html = f"<script type=\"text/javascript\">const x = \">\"; var y = \"{M}\";</script>"
    occ = classify_reflection(html, M, "text/html")["occurrences"][0]
    assert occ["context"] == "script_block"


def test_encoded_only_reflection():
    marker = "hb ref+123"
    html = "<div>hb%20ref%2B123</div>"
    r = classify_reflection(html, marker, "text/html")
    assert r["found"] and r["encoded"]
    assert r["occurrences"][0]["escaped_as"] == "url_encoded"
    r2 = classify_reflection("<div>nothing here</div>", marker, "text/html")
    assert not r2["found"]


def test_json_path_reflection():
    body = '{"data": {"items": [{"name": "hello hbref1234"}]}, "ok": true}'
    r = classify_reflection(body, M, "application/json")
    assert r["found"]
    assert r["occurrences"][0]["context"] == "json_string"
    assert r["occurrences"][0]["path"] == "$.data.items[0].name"


def test_not_found():
    r = classify_reflection("<html><body>nothing</body></html>", M, "text/html")
    assert not r["found"]
    assert r["summary"] == "marker not found"
