"""Findings and how they are rendered."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Level = Literal["error", "warn", "info", "pass"]
ORDER: dict[str, int] = {"error": 0, "warn": 1, "info": 2, "pass": 3}

# Where each rule comes from. "MUST"/"SHOULD" are quoted from the normative text.
SPEC = "https://github.com/modelcontextprotocol/ext-server-card/blob/main/docs/discovery.md"

# Every code a finding can carry. tests/test_codes.py keeps this equal to the codes used in the source.
CODES: frozenset[str] = frozenset(
    {
        "air-identifier",
        "air-publisher",
        "auth-required",
        "cache-control",
        "card-location",
        "catalog-entries",
        "catalog-entry",
        "catalog-no-mcp",
        "catalog-other",
        "catalog-shape",
        "catalog-spec-version",
        "conditional-get",
        "cors",
        "cors-expose",
        "cors-origin",
        "cors-preflight",
        "default-not-choice",
        "etag",
        "extinfo-untrusted",
        "hint",
        "http-status",
        "https",
        "icon-insecure",
        "json",
        "leaked-secret",
        "live-auth",
        "live-drift",
        "live-name",
        "live-not-mcp",
        "live-serverinfo",
        "live-skipped",
        "live-title",
        "live-unavailable",
        "live-unreachable",
        "live-version",
        "media-type",
        "no-remotes",
        "not-found",
        "private-endpoint",
        "redirect",
        "remote-insecure",
        "schema",
        "secret-default",
        "secret-literal",
        "sse-transport",
        "template-undeclared",
        "template-unused",
        "unknown-field",
        "unreachable",
        "version-range",
        "version-unknown",
        "version-unpublished",
        "versions-missing",
        "wrong-document",
    }
)


@dataclass
class Finding:
    level: Level
    code: str  # stable id, usable with --ignore
    message: str
    subject: str = ""  # URL or JSON pointer the finding is about
    hint: str = ""  # how to fix it

    def as_dict(self) -> dict[str, str]:
        return {k: v for k, v in asdict(self).items() if v}


@dataclass
class Section:
    title: str  # e.g. "card https://mcp.example.com/mcp/server-card"
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)  # parsed document, for --json

    def add(self, level: Level, code: str, message: str, subject: str = "", hint: str = "") -> None:
        self.findings.append(Finding(level, code, message, subject, hint))


@dataclass
class Report:
    target: str
    sections: list[Section] = field(default_factory=list)

    def section(self, title: str) -> Section:
        s = Section(title)
        self.sections.append(s)
        return s

    def filtered(self, ignore: set[str]) -> Report:
        out = Report(self.target)
        for s in self.sections:
            out.sections.append(Section(s.title, [f for f in s.findings if f.code not in ignore], s.data))
        return out

    def count(self, level: Level) -> int:
        return sum(1 for s in self.sections for f in s.findings if f.level == level)

    def exit_code(self, strict: bool) -> int:
        if self.count("error"):
            return 1
        if strict and self.count("warn"):
            return 1
        return 0

    def to_json(self) -> str:
        return json.dumps({
            "target": self.target,
            "summary": {lvl: self.count(lvl) for lvl in ("error", "warn", "info", "pass")},
            "sections": [{"title": s.title, "findings": [f.as_dict() for f in s.findings],
                          **({"document": s.data} if s.data else {})} for s in self.sections],
        }, indent=2)


_ICON = {"error": "✗", "warn": "!", "info": "i", "pass": "✓"}
_COLOR = {"error": "31", "warn": "33", "info": "36", "pass": "32"}


def _use_color(stream: Any) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


def render_text(report: Report, *, verbose: bool = False, stream: Any = None) -> str:
    stream = stream or sys.stdout
    color = _use_color(stream)

    def paint(level: str, text: str) -> str:
        return f"\033[{_COLOR[level]}m{text}\033[0m" if color else text

    lines = [f"cardcheck {report.target}"]
    for s in report.sections:
        lines.append("")
        lines.append(s.title)
        shown = sorted(s.findings, key=lambda f: ORDER[f.level])
        hidden = 0
        for f in shown:
            if f.level == "pass" and not verbose:
                hidden += 1
                continue
            subj = f" [{f.subject}]" if f.subject else ""
            lines.append(f"  {paint(f.level, _ICON[f.level])} {f.code}: {f.message}{subj}")
            if f.hint:
                lines.append(f"      fix: {f.hint}")
        if hidden:
            lines.append(f"  {paint('pass', _ICON['pass'])} {hidden} check(s) passed" + ("" if verbose else " (-v to list)"))
    e, w = report.count("error"), report.count("warn")
    lines.append("")
    verdict = "FAIL" if e else ("PASS with warnings" if w else "PASS")
    lines.append(paint("error" if e else ("warn" if w else "pass"),
                       f"{verdict}: {e} error(s), {w} warning(s), {report.count('info')} note(s), {report.count('pass')} passed"))
    return "\n".join(lines)
