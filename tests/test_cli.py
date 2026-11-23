from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from cardcheck.cli import main
from cardcheck.devserver import DevServer
from conftest import good


def test_lint_exit_codes_and_json(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    p = tmp_path / "card.json"
    p.write_text(json.dumps(good()))
    assert main(["lint", str(p)]) == 0
    card = good()
    card["transport"] = {}
    p.write_text(json.dumps(card))
    assert main(["lint", str(p)]) == 0
    assert main(["lint", str(p), "--strict"]) == 1
    assert main(["lint", str(p), "--strict", "--ignore", "unknown-field"]) == 0
    capsys.readouterr()
    del card["name"]
    p.write_text(json.dumps(card))
    assert main(["lint", str(p), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["error"] == 1 and out["sections"][0]["document"]["version"] == "1.2.3"


def test_lint_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer(breaks=frozenset({"no-cors"})) as srv:
        assert main(["lint", srv.base + "/mcp"]) == 1
    out = capsys.readouterr().out
    assert "✗ cors-origin" in out and "fix: add Access-Control-Allow-Origin: *" in out and "FAIL:" in out


def test_discover(capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer() as srv:
        assert main(["discover", srv.base + "/.well-known/ai-catalog.json", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["servers"]
    assert rows[0]["name"] == "dev.cardcheck/fixture" and rows[0]["optional"] == ["Authorization"]


def test_discover_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer() as srv:
        assert main(["discover", srv.base + "/nope/server-card"]) == 1
    assert "no MCP Server Cards found" in capsys.readouterr().out


def test_add_writes_project_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        with DevServer() as srv:
            assert main(["add", srv.base + "/mcp", "--client", "claude", "--write"]) == 0
            assert main(["add", srv.base + "/mcp", "--client", "vscode", "--write", "--include-optional"]) == 0
            assert main(["add", srv.base + "/mcp", "--client", "codex"]) == 0
    finally:
        os.chdir(cwd)
    captured = capsys.readouterr()
    cfg = json.loads((tmp_path / ".mcp.json").read_text())
    assert cfg["mcpServers"]["cardcheck-fixture"]["url"].endswith("/mcp")
    assert "headers" not in cfg["mcpServers"]["cardcheck-fixture"]
    vs = json.loads((tmp_path / ".vscode" / "mcp.json").read_text())
    assert vs["inputs"][0]["password"] is True
    assert "[mcp_servers.cardcheck-fixture]" in captured.out
    assert "skipped optional header(s): Authorization" in captured.err


def test_add_needs_pick_for_many(capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer(breaks=frozenset({"inline-extinfo"})) as srv:
        url = srv.base + "/.well-known/ai-catalog.json"
        assert main(["add", url, "--client", "cursor"]) == 2
        assert "choose one with --pick" in capsys.readouterr().err
        assert main(["add", url, "--client", "cursor", "--pick", "dev.cardcheck/inline"]) == 0


def test_bad_var_syntax() -> None:
    with pytest.raises(SystemExit, match="NAME=VALUE"):
        main(["lint", "x.json", "--var", "novalue"])
