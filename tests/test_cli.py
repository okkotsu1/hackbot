import json

import pytest

from hackbot.cli import main


def test_cli_init_and_targets(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HACKBOT_TARGETS", str(tmp_path / "targets"))
    rc = main(["init", "demo", "--url", "https://app.example.com/", "--host", "api.example.com",
               "--exclude", "/logout", "--variant", "blackbox-arena", "--allow-private"])
    assert rc == 0
    tdir = tmp_path / "targets" / "demo"
    scope = json.loads((tdir / "scope.json").read_text(encoding="utf-8"))
    assert scope["variant"] == "blackbox-arena"
    assert "https://app.example.com" in scope["in_scope"]
    assert "https://api.example.com" in scope["in_scope"]
    assert scope["out_of_scope"] == ["/logout"]
    assert scope["allow_private_ips"] is True
    assert "BBCTF" in scope["flag_regex"]
    for f in ["CLAUDE.md", "AGENTS.md", "APPLICATION.md", "NOTES.md", "sessions/INDEX.md", "evidence/NOTE-TEMPLATE.md"]:
        assert (tdir / f).exists(), f
    claude_text = (tdir / "CLAUDE.md").read_text(encoding="utf-8")
    assert "demo" in claude_text
    assert "2 competing explanations" in claude_text and "hackbot keepalive" in claude_text
    assert (tmp_path / "targets" / ".current").read_text(encoding="utf-8").strip() == "demo"
    capsys.readouterr()
    assert main(["targets", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["name"] == "demo" and rows[0]["variant"] == "blackbox-arena"
    assert main(["show"]) == 0
    assert main(["use", "demo"]) == 0


def test_cli_cvss_command(capsys):
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["base_score"] == 6.1 and data["base_severity"] == "medium"
    assert main(["cvss", "not-a-vector"]) == 2


def test_cli_hypothesis_and_validate(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HACKBOT_TARGETS", str(tmp_path / "targets"))
    assert main(["init", "demo", "--url", "https://app.example.com/"]) == 0
    capsys.readouterr()
    assert main(["hypothesis", "add", "Test IDOR on /api/orders/{id}", "--confidence", "medium",
                 "--evidence-for", "op_001"]) == 0
    h = json.loads(capsys.readouterr().out)
    assert h["id"] == "h_001" and h["status"] == "open"
    assert main(["hypothesis", "update", "h_001", "--status", "blocked", "--note", "need second account"]) == 0
    h = json.loads(capsys.readouterr().out)
    assert h["status"] == "blocked" and h["notes"][0]["text"] == "need second account"
    assert main(["hypothesis", "list"]) == 0
    assert "h_001" in capsys.readouterr().out


def test_cli_request_blocks_out_of_scope(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HACKBOT_TARGETS", str(tmp_path / "targets"))
    assert main(["init", "demo", "--url", "https://app.example.com/"]) == 0
    capsys.readouterr()
    rc = main(["request", "GET", "https://not-in-scope.example/"])
    assert rc == 3
    assert "SCOPE BLOCKED" in capsys.readouterr().err

def test_cli_keepalive_command(tmp_path, monkeypatch, capsys, server):
    monkeypatch.setenv("HACKBOT_TARGETS", str(tmp_path / "targets"))
    assert main(["init", "demo", "--url", server + "/", "--allow-private", "--max-rps", "0"]) == 0
    capsys.readouterr()
    assert main(["keepalive", "--interval", "0", "--count", "1", "--url", "/api/data"]) == 0
    out = capsys.readouterr().out
    assert "op_001" in out and "Keepalive stopped: max_pings" in out
