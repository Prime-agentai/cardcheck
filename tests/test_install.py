from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from cardcheck.install import InstallError, merge_into, plan, render, slug
from conftest import good


def card_with_auth() -> dict[str, Any]:
    card = good()
    card["title"] = "Acme Docs"
    r = card["remotes"][0]
    r["url"] = "https://{tenant}.acme.example/mcp"
    r["variables"] = {"tenant": {"default": "eu", "choices": ["eu", "us"]}}
    r["headers"] = [
        {"name": "Authorization", "isRequired": True, "isSecret": True, "value": "Bearer {token}",
         "variables": {"token": {"isSecret": True, "description": "Acme token"}}},
        {"name": "X-Org", "isRequired": True, "value": "{org}", "variables": {"org": {}}},
        {"name": "X-Api-Key", "isRequired": False, "isSecret": True},
    ]
    return card


def test_slug() -> None:
    assert slug({"title": "Hugging Face"}) == "hugging-face"
    assert slug({"name": "com.notion/mcp"}) == "notion"
    assert slug({"name": "io.github.upstash/context7"}) == "context7"


def test_plan_resolves_url_and_keeps_secrets_out() -> None:
    p = plan(card_with_auth(), values={"org": "o1", "token": "should-not-appear"})
    assert p.url == "https://eu.acme.example/mcp"
    assert [s.env for s in p.secrets] == ["ACME_DOCS_TOKEN"]
    assert p.skipped == ["X-Api-Key"]
    assert any("ignored --var token" in n for n in p.notes)
    for client in ("claude", "cursor", "vscode", "codex"):
        doc, _ = render(p, client)
        assert "should-not-appear" not in json.dumps(doc)


def test_required_inputs_and_choices() -> None:
    with pytest.raises(InstallError, match="--var org=VALUE"):
        plan(card_with_auth())
    with pytest.raises(InstallError, match="not one of"):
        plan(card_with_auth(), values={"org": "o", "tenant": "ap"})


def test_secret_in_url_refused() -> None:
    card = good()
    card["remotes"][0]["url"] = "https://x.example/{k}/mcp"
    card["remotes"][0]["variables"] = {"k": {"isSecret": True}}
    with pytest.raises(InstallError, match="secret"):
        plan(card)


def test_render_each_client() -> None:
    p = plan(card_with_auth(), values={"org": "o1"}, include_optional=True)
    claude, f1 = render(p, "claude")
    assert f1 == ".mcp.json"
    assert claude == {"mcpServers": {"acme-docs": {"type": "http", "url": "https://eu.acme.example/mcp", "headers": {
        "Authorization": "Bearer ${ACME_DOCS_TOKEN}", "X-Org": "o1", "X-Api-Key": "${ACME_DOCS_X_API_KEY}"}}}}
    cursor, _ = render(p, "cursor")
    assert isinstance(cursor, dict)
    assert cursor["mcpServers"]["acme-docs"]["headers"]["Authorization"] == "Bearer ${env:ACME_DOCS_TOKEN}"
    vscode, f3 = render(p, "vscode")
    assert f3 == ".vscode/mcp.json" and isinstance(vscode, dict)
    assert vscode["servers"]["acme-docs"]["headers"]["Authorization"] == "Bearer ${input:acme_docs_token}"
    assert {i["id"] for i in vscode["inputs"]} == {"acme_docs_token", "acme_docs_x_api_key"}
    assert all(i["password"] for i in vscode["inputs"])
    codex, f4 = render(p, "codex")
    assert f4 is None and isinstance(codex, str)
    parsed = tomllib.loads(codex)["mcp_servers"]["acme-docs"]
    assert parsed == {"url": "https://eu.acme.example/mcp", "bearer_token_env_var": "ACME_DOCS_TOKEN",
                      "http_headers": {"X-Org": "o1"}, "env_http_headers": {"X-Api-Key": "ACME_DOCS_X_API_KEY"}}


def test_merge_preserves_other_servers(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    f.write_text(json.dumps({"mcpServers": {"other": {"type": "stdio", "command": "x"}}}))
    p = plan(good())
    doc, _ = render(p, "claude")
    assert isinstance(doc, dict)
    assert merge_into(f, doc) == "added"
    assert merge_into(f, doc) == "unchanged"
    data = json.loads(f.read_text())
    assert set(data["mcpServers"]) == {"other", "weather"}
    changed = json.loads(json.dumps(doc))
    changed["mcpServers"]["weather"]["url"] = "https://elsewhere.example/mcp"
    with pytest.raises(InstallError, match="already has"):
        merge_into(f, changed)
    assert merge_into(f, changed, force=True) == "replaced"


def test_merge_refuses_broken_json(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    f.write_text("{not json")
    doc, _ = render(plan(good()), "claude")
    assert isinstance(doc, dict)
    with pytest.raises(InstallError, match="not valid JSON"):
        merge_into(f, doc)
    assert f.read_text() == "{not json"


def test_vscode_inputs_not_duplicated(tmp_path: Path) -> None:
    f = tmp_path / "mcp.json"
    doc, _ = render(plan(card_with_auth(), values={"org": "o"}), "vscode")
    assert isinstance(doc, dict)
    merge_into(f, doc)
    merge_into(f, doc)
    assert len(json.loads(f.read_text())["inputs"]) == 1
