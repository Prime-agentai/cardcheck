from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

import pytest

from cardcheck.devserver import DevServer
from cardcheck.lint import Options, Result, run
from cardcheck.report import Finding
from cardcheck.schema import SCHEMA_URL

GOOD: dict[str, Any] = {
    "$schema": SCHEMA_URL,
    "name": "com.example/weather",
    "version": "1.2.3",
    "title": "Weather",
    "description": "Forecasts.",
    "remotes": [{
        "type": "streamable-http",
        "url": "https://mcp.example.com/mcp",
        "supportedProtocolVersions": ["2025-11-25"],
    }],
}


def good() -> dict[str, Any]:
    return copy.deepcopy(GOOD)


def findings(result: Result, level: str | None = None) -> list[Finding]:
    return [f for s in result.report.sections for f in s.findings if level is None or f.level == level]


def codes(result: Result, level: str | None = None) -> set[str]:
    return {f.code for f in findings(result, level)}


@pytest.fixture
def server(request: pytest.FixtureRequest) -> Iterator[DevServer]:
    breaks = getattr(request, "param", frozenset())
    with DevServer(breaks=frozenset(breaks)) as srv:
        yield srv


def lint(target: str, **kw: Any) -> Result:
    return run(target, Options(**kw))
