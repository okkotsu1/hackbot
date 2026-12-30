from pathlib import Path

import pytest

from hackbot.analysis.js_analyzer import analyze_paths, render_js_markdown
from hackbot.analysis.reflect import classify_reflection

HAS_NODE_DEPS = Path(__file__).resolve().parent.parent.joinpath(
    "tools", "js_ast_analyzer", "node_modules", "@babel", "parser").exists()


@pytest.mark.skipif(not HAS_NODE_DEPS, reason="Babel deps not installed")
def test_analyze_paths_python_wrapper(tmp_path):
    tdir = tmp_path / "t"
    (tdir / "js").mkdir(parents=True)
    (tdir / "js" / "app.js").write_text(
        "const s = '/api/secret';\nfetch(s);\nwindow.onmessage = (e) => { document.body.innerHTML = e.data; };\n",
        encoding="utf-8",
    )
    (tdir / "js" / "data.html").write_text("const x = 1; fetch('/api/from-html-js');", encoding="utf-8")
    (tdir / "js" / "bad.js").write_text("function ( {", encoding="utf-8")
    inputs = [tdir / "js" / "app.js", tdir / "js" / "data.html", tdir / "js" / "bad.js"]
    report = analyze_paths(tdir, inputs, out_dir=tdir, label="js-report")
    assert report["status"] == "partial"  # bad.js failed
    by = {Path(f["path"]).name: f for f in report["files"]}
    assert by["app.js"]["status"] == "checked"
    assert by["data.html"]["status"] == "checked"
    assert "html extension" in by["data.html"]["reason"]
    assert by["bad.js"]["status"] == "failed"
    assert (tdir / "js-report.json").exists() and (tdir / "js-report.md").exists()
    md = (tdir / "js-report.md").read_text(encoding="utf-8")
    assert "Coverage gaps" in md and "bad.js" in md
    types = {o["type"] for o in report["observations"]}
    assert "postmessage_listener" in types and "tainted_html_sink" in types


@pytest.mark.skipif(not HAS_NODE_DEPS, reason="Babel deps not installed")
def test_analyzer_marks_complete_when_clean(tmp_path):
    tdir = tmp_path / "c"
    (tdir / "js").mkdir(parents=True)
    (tdir / "js" / "clean.js").write_text("const url = '/api/ok'; fetch(url);\n", encoding="utf-8")
    report = analyze_paths(tdir, [tdir / "js" / "clean.js"], out_dir=tdir, label="r")
    assert report["status"] == "complete"
    assert report["summary"]["unresolved"] == 0
