"""Turn a target (domain, URL or file) into a Report, following the spec's client discovery flow."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .checks import (
    CARD_TYPE, CATALOG_TYPE, Ctx, check_caching, check_card_document, check_catalog_document, check_cors,
    check_media_type, check_recommended_location, check_status, check_transport, parse_json,
)
from .fetch import read_local
from .live import check_live
from .report import Report, Section


@dataclass
class FoundCard:
    card: dict[str, Any]
    source: str  # URL or file it came from, or "<catalog url>#/entries/N" when inline
    inline: bool = False


@dataclass
class Options:
    live: bool = False
    values: dict[str, str] = field(default_factory=dict)  # --var
    headers: dict[str, str] = field(default_factory=dict)  # --header, live check only
    ctx: Ctx = field(default_factory=Ctx)


@dataclass
class Result:
    report: Report
    cards: list[FoundCard] = field(default_factory=list)


def _looks_like_path(target: str) -> bool:
    t = target.strip()
    return t.startswith(("./", "../", "/", "~", ".\\")) or t.lower().endswith(".json") or "\\" in t


def classify(target: str) -> tuple[str, str]:
    """Return (kind, location): kind is file | catalog | card, location is a path or URL."""
    if os.path.exists(target):
        return "file", target
    if "://" not in target:
        if _looks_like_path(target):
            # A mistyped file name must say "cannot read", not go off and resolve it as a domain.
            return "file", target
        host = target.strip().strip("/")
        return "catalog", f"https://{host}/.well-known/ai-catalog.json"
    path = urlsplit(target).path
    if path.endswith("/.well-known/ai-catalog.json"):
        return "catalog", target
    if path.endswith("/server-card") or path.endswith(".json"):
        return "card", target
    # An MCP endpoint: the reserved location is <streamable-http-url>/server-card.
    return "card", target.rstrip("/") + "/server-card"


def run(target: str, opts: Options) -> Result:
    kind, where = classify(target)
    result = Result(Report(target))
    if kind == "file":
        _lint_file(where, opts, result)
    elif kind == "catalog":
        _lint_catalog(where, opts, result, from_domain="://" not in target)
    else:
        _lint_card_url(where, opts, result)
    return result


def _lint_file(path: str, opts: Options, result: Result) -> None:
    resp = read_local(path)
    sec = result.report.section(f"file {path}")
    if resp.status == 0:
        sec.add("error", "unreachable", f"cannot read {path}: {resp.error}")
        return
    doc = parse_json(resp, sec, "file")
    if isinstance(doc, dict) and "entries" in doc and "remotes" not in doc:
        sec.title = f"catalog {path}"
        _catalog_entries(doc, sec, resp.url, opts, result)
        return
    sec.title = f"card {path}"
    if doc is not None:
        check_card_document(doc, sec, card_url=resp.url)
        _after_card(doc, resp.url, sec, opts, result, inline=False, hosted=False)


def _lint_catalog(url: str, opts: Options, result: Result, from_domain: bool) -> None:
    sec = result.report.section(f"catalog {url}")
    resp = opts.ctx.get(url, f"{CATALOG_TYPE}, application/json;q=0.9")
    check_transport(resp, sec, url)
    if not check_status(resp, sec, "AI Catalog"):
        if from_domain and resp.status in (404, 0):
            host = urlsplit(url).hostname
            sec.add("info", "hint", f"no domain-level discovery on {host}; if you publish only a card, lint the "
                    f"MCP endpoint instead: cardcheck lint https://{host}/mcp")
        return
    check_media_type(resp, sec, CATALOG_TYPE)
    check_cors(resp, sec, opts.ctx, required=False)
    doc = parse_json(resp, sec, "AI Catalog")
    if doc is not None:
        _catalog_entries(doc, sec, resp.url, opts, result)


def _catalog_entries(doc: Any, sec: Section, catalog_url: str, opts: Options, result: Result) -> None:
    hosted = catalog_url.startswith(("http://", "https://"))
    for entry in check_catalog_document(doc, sec, catalog_url if hosted else None):
        ident = entry.get("identifier", "?")
        if "url" in entry:
            _lint_card_url(str(entry["url"]), opts, result, label=f" ({ident})")
        else:
            data = entry.get("data")
            csec = result.report.section(f"inline card {ident} ({catalog_url}#{entry['_where']}/data)")
            check_card_document(data, csec, card_url=catalog_url, inline=True)
            if isinstance(data, dict):
                _after_card(data, f"{catalog_url}#{entry['_where']}/data", csec, opts, result,
                            inline=True, hosted=False)


def _lint_card_url(url: str, opts: Options, result: Result, label: str = "") -> None:
    sec = result.report.section(f"card {url}{label}")
    resp = opts.ctx.get(url, CARD_TYPE)
    check_transport(resp, sec, url)
    if not check_status(resp, sec, "Server Card"):
        return
    check_media_type(resp, sec, CARD_TYPE)
    check_cors(resp, sec, opts.ctx)
    check_caching(resp, sec, opts.ctx, CARD_TYPE)
    card = parse_json(resp, sec, "Server Card")
    if card is None:
        return
    if isinstance(card, dict) and "entries" in card and "remotes" not in card:
        sec.add("warn", "wrong-document", "this URL serves an AI Catalog, not a Server Card")
        _catalog_entries(card, sec, resp.url, opts, result)
        return
    # A card fetched through a cross-origin redirect is judged by where it really came from.
    check_card_document(card, sec, card_url=resp.url)
    _after_card(card, resp.url, sec, opts, result, inline=False, hosted=True)


def _after_card(card: Any, source: str, sec: Section, opts: Options, result: Result,
                *, inline: bool, hosted: bool) -> None:
    if not isinstance(card, dict):
        return
    result.cards.append(FoundCard(card, source, inline))
    if hosted:
        check_recommended_location(card, source, sec, opts.ctx)
    if opts.live:
        check_live(card, sec, opts.ctx, opts.values, opts.headers)
