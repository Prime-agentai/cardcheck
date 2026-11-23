"""The rules a schema cannot express, run on card documents with no network."""

from __future__ import annotations

from typing import Any

from cardcheck.checks import check_card_document, check_catalog_document
from cardcheck.report import Section
from conftest import good


def run_card(card: Any, url: str | None = "https://mcp.example.com/mcp/server-card", inline: bool = False) -> Section:
    sec = Section("t")
    check_card_document(card, sec, card_url=url, inline=inline)
    return sec


def has(sec: Section, code: str, level: str | None = None) -> bool:
    return any(f.code == code and (level is None or f.level == level) for f in sec.findings)


def fake(prefix: str, n: int = 36) -> str:
    return prefix + "Q" * n  # assembled at runtime: no token-shaped literal in the repo


def test_good_card_is_clean() -> None:
    sec = run_card(good())
    assert not [f for f in sec.findings if f.level in ("error", "warn")]


def test_unknown_top_level_and_remote_fields() -> None:
    card = good()
    card["transport"] = {"type": "streamable-http"}
    card["remotes"][0]["endpoint"] = "x"
    sec = run_card(card)
    assert [f.subject for f in sec.findings if f.code == "unknown-field"] == ["/transport", "/remotes/0/endpoint"]


def test_leaked_tokens_anywhere() -> None:
    for value in (fake("ghp_"), fake("sk-ant-"), "Bearer " + "a1" * 20, fake("xoxb-", 20)):
        card = good()
        card["_meta"] = {"com.example/x": {"note": value}}
        assert has(run_card(card), "leaked-secret", "error"), value


def test_placeholders_are_not_leaks() -> None:
    card = good()
    card["remotes"][0]["headers"] = [{"name": "Authorization", "isSecret": True, "value": "Bearer {token}",
                                      "variables": {"token": {"isSecret": True, "placeholder": "ctx7sk-..."}}}]
    sec = run_card(card)
    assert not has(sec, "leaked-secret")
    assert not has(sec, "secret-literal")


def test_secret_literal_and_secret_default() -> None:
    card = good()
    card["remotes"][0]["headers"] = [
        {"name": "X-Key", "isSecret": True, "value": "fixed"},
        {"name": "Authorization", "value": "Bearer {t}", "variables": {"t": {"isSecret": True, "default": "abc"}}},
    ]
    sec = run_card(card)
    assert has(sec, "secret-literal", "error")
    assert has(sec, "secret-default", "error")


def test_templates_declared_and_used() -> None:
    card = good()
    r = card["remotes"][0]
    r["url"] = "https://{tenant}.example.com/{region}/mcp"
    r["variables"] = {"tenant": {"default": "acme"}, "unused": {}}
    r["headers"] = [{"name": "X", "value": "{a}", "variables": {"b": {}}}]
    sec = run_card(card)
    undeclared = sorted(f.message for f in sec.findings if f.code == "template-undeclared")
    unused = sorted(f.subject for f in sec.findings if f.code == "template-unused")
    assert len(undeclared) == 2 and "{region}" in undeclared[1] and "{a}" in undeclared[0]
    assert unused == ["/remotes/0/headers/0/variables/b", "/remotes/0/variables/unused"]


def test_private_endpoints_error_publicly_but_note_locally() -> None:
    for host in ("10.0.0.5", "localhost:8080", "mcp.corp", "192.168.1.2"):
        card = good()
        card["remotes"][0]["url"] = f"http://{host}/mcp"
        assert has(run_card(card), "private-endpoint", "error"), host
        assert has(run_card(card, url="file:///tmp/card.json"), "private-endpoint", "info"), host


def test_private_endpoint_through_variable_default() -> None:
    card = good()
    card["remotes"][0]["url"] = "https://{host}/mcp"
    card["remotes"][0]["variables"] = {"host": {"default": "10.1.2.3"}}
    assert has(run_card(card), "private-endpoint", "error")


def test_plain_http_remote_and_icon() -> None:
    card = good()
    card["remotes"][0]["url"] = "http://mcp.example.com/mcp"
    card["icons"] = [{"src": "http://example.com/i.png"}]
    sec = run_card(card)
    assert has(sec, "remote-insecure", "warn") and has(sec, "icon-insecure", "warn")


def test_versions() -> None:
    card = good()
    card["remotes"][0]["supportedProtocolVersions"] = ["2025-11-25", "2024-10-07", "2027-01-01"]
    sec = run_card(card)
    assert has(sec, "version-unpublished", "info") and has(sec, "version-unknown", "warn")
    del card["remotes"][0]["supportedProtocolVersions"]
    assert has(run_card(card), "versions-missing", "info")


def test_version_ranges() -> None:
    for v in ("latest", "^1.2.0", ">=1", "1.x", "1.2.*"):
        card = good()
        card["version"] = v
        assert has(run_card(card), "version-range", "warn"), v
    for v in ("1.2.3", "2026.11.0", "github-mcp-server/remote-15f2", "1.0.0-rc.1"):
        card = good()
        card["version"] = v
        assert not has(run_card(card), "version-range"), v


def test_extensions_info_same_origin_rule() -> None:
    card = good()
    card["remotes"][0]["extensionsInfo"] = {"io.modelcontextprotocol/events": {"egressIpRanges": []}}
    assert not has(run_card(card), "extinfo-untrusted")
    assert has(run_card(card, url="https://cards.other.example/weather"), "extinfo-untrusted", "warn")
    assert has(run_card(card, url="https://example.com/c.json", inline=True), "extinfo-untrusted", "warn")


def test_no_remotes() -> None:
    card = good()
    del card["remotes"]
    assert has(run_card(card), "no-remotes", "warn")


def test_default_not_in_choices() -> None:
    card = good()
    card["remotes"][0]["url"] = "https://{r}.example.com/mcp"
    card["remotes"][0]["variables"] = {"r": {"choices": ["eu", "us"], "default": "ap"}}
    assert has(run_card(card), "default-not-choice", "warn")


def test_catalog_rules() -> None:
    sec = Section("c")
    doc = {"entries": [
        {"identifier": "urn:air:example.com:mcp:a", "type": "application/mcp-server-card+json", "url": "https://e/a"},
        {"identifier": "urn:air:other.com:mcp:b", "type": "application/mcp-server-card+json", "data": good()},
        {"identifier": "c", "type": "application/mcp-server-card+json", "url": "https://e/c", "data": {}},
        {"identifier": "plain-id", "type": "application/mcp-server-card+json", "url": "https://e/d"},
        {"identifier": "urn:air:example.com:a2a:x", "type": "application/a2a-agent-card+json", "url": "https://e/x"},
        {"type": "application/mcp-server-card+json", "url": "https://e/e"},
    ]}
    cards = check_catalog_document(doc, sec, "https://example.com/.well-known/ai-catalog.json")
    assert [c["_where"] for c in cards] == ["/entries/0", "/entries/1", "/entries/3", "/entries/5"]
    got = {(f.code, f.level) for f in sec.findings}
    assert ("catalog-spec-version", "warn") in got
    assert ("catalog-entry", "error") in got  # both url and data; missing identifier
    assert ("air-identifier", "info") in got
    assert ("air-publisher", "info") in got
    assert ("catalog-other", "info") in got


def test_catalog_without_entries() -> None:
    sec = Section("c")
    assert check_catalog_document({"specVersion": "1.0"}, sec, None) == []
    assert any(f.code == "catalog-entries" and f.level == "error" for f in sec.findings)
