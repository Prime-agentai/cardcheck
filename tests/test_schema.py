from __future__ import annotations

import json
from pathlib import Path

import pytest

from cardcheck.schema import UnsupportedSchema, Validator, is_uri, validate_card
from conftest import good

UPSTREAM = Path(__file__).parent / "fixtures" / "upstream"


@pytest.mark.parametrize("path", sorted((UPSTREAM / "valid").glob("*.json")), ids=lambda p: p.name)
def test_upstream_valid_examples_pass(path: Path) -> None:
    assert validate_card(json.loads(path.read_text())) == []


@pytest.mark.parametrize("path", sorted((UPSTREAM / "invalid").glob("*.json")), ids=lambda p: p.name)
def test_upstream_invalid_examples_fail(path: Path) -> None:
    assert validate_card(json.loads(path.read_text())) != []


def test_error_paths_are_json_pointers() -> None:
    card = good()
    card["remotes"][0]["extensionsInfo"] = {"io.modelcontextprotocol/tasks": True}
    errs = validate_card(card)
    assert [e.path for e in errs] == ["/remotes/0/extensionsInfo/io.modelcontextprotocol~1tasks"]


def test_lengths_enums_and_formats() -> None:
    card = good()
    card["title"] = "x" * 101
    card["remotes"][0]["type"] = "websocket"
    card["icons"] = [{"src": "logo.png"}]
    card["description"] = ""
    msgs = " | ".join(str(e) for e in validate_card(card))
    assert "maximum is 100" in msgs
    assert "is not one of" in msgs
    assert "format: uri" in msgs
    assert "minimum is 1" in msgs


def test_templated_url_matches_pattern() -> None:
    card = good()
    card["remotes"][0]["url"] = "{base}/mcp"
    card["remotes"][0]["variables"] = {"base": {"default": "https://x.example"}}
    assert validate_card(card) == []
    card["remotes"][0]["url"] = "ftp://x/mcp"
    assert validate_card(card)


def test_bool_is_not_integer_and_anyof_jsonvalue() -> None:
    card = good()
    card["_meta"] = {"com.example/x": {"n": 1, "ok": True, "list": [1, "a", {"b": None}]}}
    # _meta is an open object (additionalProperties: {}), so anything goes.
    assert validate_card(card) == []
    card["remotes"][0]["extensionsInfo"] = {"x.y/z": {"v": None}}  # null is not a JSONValue here
    assert validate_card(card)


def test_unsupported_keywords_refuse_rather_than_pass() -> None:
    with pytest.raises(UnsupportedSchema):
        Validator({"$defs": {"A": {"type": "object", "oneOf": []}}})


def test_is_uri() -> None:
    assert is_uri("https://a.example/x")
    assert is_uri("data:image/png;base64,AAAA")
    assert not is_uri("/relative/logo.png")
    assert not is_uri("https://")
    assert not is_uri("https://a.example/with space")
