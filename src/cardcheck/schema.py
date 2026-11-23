"""A small JSON Schema (2020-12) validator for the subset the Server Card schema uses.

The upstream schema (vendored in ``data/``, Apache-2.0, from
modelcontextprotocol/ext-server-card) uses: ``$ref`` to local ``$defs``, ``type``, ``required``,
``properties``, ``additionalProperties``, ``items``, ``enum``, ``anyOf``, ``pattern``,
``minLength``/``maxLength`` and ``format: uri``. This module implements exactly those, so
cardcheck has no runtime dependencies. Anything outside the subset raises, rather than passing
silently: a validator that quietly ignores a keyword is worse than none.

``format`` is an annotation by default in 2020-12. We assert ``uri`` anyway (an icon ``src`` of
``"logo.png"`` breaks every client that renders it) and say so in the finding.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"
SCHEMA_SOURCE = "modelcontextprotocol/ext-server-card@28db12c (Apache-2.0)"

_ANNOTATIONS = frozenset({"description", "$schema", "title", "default", "examples", "$comment"})
_SUPPORTED = frozenset({
    "$ref", "$defs", "type", "required", "properties", "additionalProperties", "items", "enum",
    "anyOf", "pattern", "minLength", "maxLength", "format",
}) | _ANNOTATIONS


class UnsupportedSchema(Exception):
    """The schema uses a keyword this validator does not implement."""


@dataclass(frozen=True)
class SchemaError:
    path: str  # JSON Pointer into the instance ("" is the root)
    message: str

    def __str__(self) -> str:
        return f"{self.path or '/'}: {self.message}"


def pointer(parts: tuple[str | int, ...]) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def _type_ok(value: Any, t: str) -> bool:
    if t == "string":
        return isinstance(value, str)
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "integer":
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and value.is_integer())
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "null":
        return value is None
    raise UnsupportedSchema(f"unknown type {t!r}")


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def is_uri(value: str) -> bool:
    """RFC 3986 absolute URI: a scheme, and for http(s) a host. ``data:`` URIs are allowed."""
    parts = urlsplit(value)
    if not parts.scheme or not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", parts.scheme):
        return False
    if any(c.isspace() for c in value):
        return False
    if parts.scheme in ("http", "https"):
        return bool(parts.netloc)
    return True


class Validator:
    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        self._check_supported(root)

    def _check_supported(self, node: Any) -> None:
        if isinstance(node, dict):
            for key, sub in node.items():
                if key not in _SUPPORTED:
                    raise UnsupportedSchema(f"schema keyword {key!r} is not implemented")
                if key in ("properties", "$defs"):
                    for s in sub.values():
                        self._check_supported(s)
                elif key in ("items", "additionalProperties") and isinstance(sub, dict):
                    self._check_supported(sub)
                elif key == "anyOf":
                    for s in sub:
                        self._check_supported(s)

    def _resolve(self, ref: str) -> dict[str, Any]:
        if not ref.startswith("#/"):
            raise UnsupportedSchema(f"only local $ref is supported, got {ref!r}")
        node: Any = self.root
        for part in ref[2:].split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        if not isinstance(node, dict):
            raise UnsupportedSchema(f"$ref {ref!r} does not point at a schema object")
        return node

    def validate(self, instance: Any, ref: str) -> list[SchemaError]:
        errors: list[SchemaError] = []
        self._walk(instance, self._resolve(ref), (), errors)
        return errors

    def _walk(self, value: Any, schema: dict[str, Any], path: tuple[str | int, ...],
              errors: list[SchemaError]) -> None:
        if "$ref" in schema:
            self._walk(value, self._resolve(schema["$ref"]), path, errors)
        here = pointer(path)
        if "anyOf" in schema:
            if not any(not self._errs(value, s, path) for s in schema["anyOf"]):
                errors.append(SchemaError(here, f"{_json_type(value)} value matches none of the allowed shapes"))
                return
        if "type" in schema:
            types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_type_ok(value, t) for t in types):
                errors.append(SchemaError(here, f"expected {' or '.join(types)}, got {_json_type(value)}"))
                return
        if "enum" in schema and value not in schema["enum"]:
            allowed = ", ".join(json.dumps(v) for v in schema["enum"])
            errors.append(SchemaError(here, f"{json.dumps(value)} is not one of {allowed}"))
        if isinstance(value, str):
            n = len(value)
            if "minLength" in schema and n < schema["minLength"]:
                errors.append(SchemaError(here, f"is {n} characters, minimum is {schema['minLength']}"))
            if "maxLength" in schema and n > schema["maxLength"]:
                errors.append(SchemaError(here, f"is {n} characters, maximum is {schema['maxLength']}"))
            if "pattern" in schema and not re.search(schema["pattern"], value):
                errors.append(SchemaError(here, f"{json.dumps(value)} does not match pattern {schema['pattern']}"))
            if schema.get("format") == "uri" and not is_uri(value):
                errors.append(SchemaError(here, f"{json.dumps(value)} is not an absolute URI (format: uri)"))
        if isinstance(value, dict):
            for req in schema.get("required", []):
                if req not in value:
                    errors.append(SchemaError(here, f"missing required property {req!r}"))
            props: dict[str, Any] = schema.get("properties", {})
            extra = schema.get("additionalProperties", True)
            for key, sub in value.items():
                if key in props:
                    self._walk(sub, props[key], (*path, key), errors)
                elif extra is False:
                    errors.append(SchemaError(here, f"property {key!r} is not allowed"))
                elif isinstance(extra, dict):
                    self._walk(sub, extra, (*path, key), errors)
        if isinstance(value, list) and isinstance(schema.get("items"), dict):
            for i, item in enumerate(value):
                self._walk(item, schema["items"], (*path, i), errors)

    def _errs(self, value: Any, schema: dict[str, Any], path: tuple[str | int, ...]) -> list[SchemaError]:
        errors: list[SchemaError] = []
        self._walk(value, schema, path, errors)
        return errors


@cache
def server_card_schema() -> dict[str, Any]:
    text = resources.files("cardcheck").joinpath("data/server-card.schema.json").read_text("utf-8")
    data = json.loads(text)
    assert isinstance(data, dict)
    return data


@cache
def _validator() -> Validator:
    return Validator(server_card_schema())


def validate_card(card: Any) -> list[SchemaError]:
    return _validator().validate(card, "#/$defs/ServerCard")


def card_properties() -> frozenset[str]:
    props = server_card_schema()["$defs"]["ServerCard"]["properties"]
    return frozenset(props) | frozenset(server_card_schema()["$defs"]["ServerCard"].get("required", []))


def remote_properties() -> frozenset[str]:
    return frozenset(server_card_schema()["$defs"]["Remote"]["properties"])
