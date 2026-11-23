"""Every --break knob of the fixture must trip exactly the rule it targets, over real HTTP."""

from __future__ import annotations

import pytest

from cardcheck.devserver import BREAKS, DevServer
from conftest import codes, findings, lint


def test_conformant_fixture_is_clean() -> None:
    with DevServer() as srv:
        res = lint(srv.base + "/mcp", live=True)
    bad = [f for f in findings(res) if f.level in ("error", "warn")]
    assert bad == []
    passed = codes(res, "pass")
    assert {"http-status", "media-type", "cors-origin", "cors-expose", "cors-preflight", "cache-control",
            "etag", "conditional-get", "schema", "card-location", "live-version", "live-drift"} <= passed


EXPECT = {
    "auth-card": ("auth-required", "error"),
    "no-cors": ("cors-origin", "error"),
    "no-expose": ("cors-expose", "warn"),
    "no-preflight": ("cors-preflight", "warn"),
    "no-cache": ("cache-control", "warn"),
    "no-304": ("conditional-get", "warn"),
    "wrong-type": ("media-type", "warn"),
    "unknown-field": ("unknown-field", "warn"),
    "leak-secret": ("leaked-secret", "error"),
    "bad-schema": ("schema", "error"),
    "drift-version": ("live-drift", "warn"),
    "overclaim": ("live-version", "warn"),
}


# Knobs that necessarily break a second rule.
ALSO = {"no-cache": {"etag"}, "no-cors": {"cors-expose", "cors-preflight"}, "leak-secret": {"secret-literal"}}


def test_every_knob_has_an_expectation() -> None:
    assert set(EXPECT) | {"card-redirect", "inline-extinfo"} == set(BREAKS)


@pytest.mark.parametrize("knob", sorted(EXPECT))
def test_knob_trips_its_rule(knob: str) -> None:
    code, level = EXPECT[knob]
    with DevServer(breaks=frozenset({knob})) as srv:
        res = lint(srv.base + "/mcp", live=True)
    got = {(f.code, f.level) for f in findings(res)}
    assert (code, level) in got, got
    # and nothing else breaks: one knob, one rule (plus the rules that knob implies)
    others = {c for c, lvl in got if lvl in ("error", "warn")} - {code} - ALSO.get(knob, set())
    assert others == set(), others


def test_drift_message_names_both_versions() -> None:
    with DevServer(breaks=frozenset({"drift-version"})) as srv:
        res = lint(srv.base + "/mcp", live=True)
    msg = next(f.message for f in findings(res) if f.code == "live-drift" and f.level == "warn")
    assert "'1.4.0'" in msg and "'9.9.9'" in msg


def test_overclaim_names_the_refused_version() -> None:
    with DevServer(breaks=frozenset({"overclaim"})) as srv:
        res = lint(srv.base + "/mcp", live=True)
    msg = next(f.message for f in findings(res) if f.code == "live-version" and f.level == "warn")
    assert "2024-11-05" in msg and "2025-11-25" in msg


def test_domain_flow_follows_catalog_to_card() -> None:
    with DevServer() as srv:
        res = lint(srv.base + "/.well-known/ai-catalog.json")
    titles = [s.title for s in res.report.sections]
    assert titles[0].startswith("catalog ") and titles[1].startswith("card ")
    assert len(res.cards) == 1 and res.cards[0].card["name"] == "dev.cardcheck/fixture"


def test_redirect_is_reported() -> None:
    with DevServer(breaks=frozenset({"card-redirect"})) as srv:
        res = lint(srv.base + "/.well-known/ai-catalog.json")
    redirect = [f for f in findings(res) if f.code == "redirect"]
    assert redirect and redirect[0].level == "info"  # same origin: a note, not a warning
    assert len(res.cards) == 1


def test_inline_card_with_extensions_info() -> None:
    with DevServer(breaks=frozenset({"inline-extinfo"})) as srv:
        res = lint(srv.base + "/.well-known/ai-catalog.json")
    assert ("extinfo-untrusted", "warn") in {(f.code, f.level) for f in findings(res)}
    assert {fc.inline for fc in res.cards} == {True, False}


def test_unreachable_and_missing() -> None:
    with DevServer() as srv:
        base = srv.base
        assert ("not-found", "error") in {(f.code, f.level) for f in findings(lint(base + "/nope/server-card"))}
    res = lint(base + "/mcp")  # server stopped
    assert ("unreachable", "error") in {(f.code, f.level) for f in findings(res)}


def test_live_skips_templated_remote_without_vars(tmp_path: object) -> None:
    from pathlib import Path

    import json

    from conftest import good
    card = good()
    card["remotes"][0]["url"] = "https://{tenant}.example.com/mcp"
    card["remotes"][0]["variables"] = {"tenant": {"isRequired": True}}
    p = Path(str(tmp_path)) / "card.json"
    p.write_text(json.dumps(card))
    res = lint(str(p), live=True)
    assert ("live-skipped", "info") in {(f.code, f.level) for f in findings(res)}
