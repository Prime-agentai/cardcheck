"""The rules. Each check appends findings to a Section; nothing here prints or exits.

Rule sources: the Server Card schema (``schema.py``) and the normative text of
ext-server-card ``docs/discovery.md`` (MUST / SHOULD quoted in messages where it matters).
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .fetch import CARD_TYPE, CATALOG_TYPE, Response, fetch, is_local_host, origin
from .report import Section
from .schema import card_properties, remote_properties, validate_card

KNOWN_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")
PRE_RELEASE_VERSIONS = ("2024-10-07",)  # shipped by early SDKs, never a published revision
TEMPLATE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
TOKEN_PATTERNS = [
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}"), "GitHub fine-grained token"),
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}"), "provider API key"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"(?i)\bbearer\s+(?![{<$])[A-Za-z0-9._~+/=-]{24,}"), "literal bearer token"),
]


@dataclass
class Ctx:
    timeout: float = 15.0
    insecure: bool = False

    def get(self, url: str, accept: str, extra: dict[str, str] | None = None) -> Response:
        return fetch(url, headers={"Accept": accept, **(extra or {})}, timeout=self.timeout,
                     insecure=self.insecure)


# ---------------------------------------------------------------- helpers

def parse_json(resp: Response, sec: Section, what: str) -> Any:
    try:
        return json.loads(resp.body.decode("utf-8-sig"))
    except UnicodeDecodeError:
        sec.add("error", "json", f"{what} is not UTF-8", resp.url)
    except json.JSONDecodeError as e:
        sec.add("error", "json", f"{what} is not valid JSON: {e.msg} at line {e.lineno} column {e.colno}", resp.url)
    return None


def _host_is_private(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if not host or TEMPLATE.search(host):
        return False
    if is_local_host(url) or host.endswith((".local", ".internal", ".lan", ".home.arpa", ".corp")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _strings(node: Any, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(node, str):
        out.append((path or "/", node))
    elif isinstance(node, dict):
        for k, v in node.items():
            out.extend(_strings(v, f"{path}/{k}"))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.extend(_strings(v, f"{path}/{i}"))
    return out


def substitute(template: str, values: dict[str, str]) -> str:
    return TEMPLATE.sub(lambda m: values.get(m.group(1), m.group(0)), template)


def is_local_source(url: str | None) -> bool:
    """Was the card read from a file or a localhost server (local development)?"""
    return bool(url) and ((url or "").startswith("file:") or is_local_host(url or ""))


# ---------------------------------------------------------------- the card document

def check_card_document(card: Any, sec: Section, *, card_url: str | None = None,
                        inline: bool = False) -> None:
    """Schema plus the semantic rules a schema cannot express."""
    errors = validate_card(card)
    for err in errors:
        sec.add("error", "schema", err.message, err.path or "/")
    if not errors:
        sec.add("pass", "schema", "valid against server-card.schema.json v1")
    if not isinstance(card, dict):
        return
    sec.data = card

    for key in card:
        if key not in card_properties():
            sec.add("warn", "unknown-field", f"top-level field {key!r} is not in the v1 schema", f"/{key}",
                    "clients ignore it; move vendor data under _meta with a namespaced key")

    version = card.get("version")
    if isinstance(version, str) and (version.lower() in ("latest", "*", "")
                                     or re.search(r"^[\^~<>=]|\s-\s|\|\||\.[xX*](\.|$)", version)):
        sec.add("warn", "version-range", f"version {version!r} is a range or alias, not a version", "/version",
                "publish the exact version the server runs; clients compare it with serverInfo.version")

    for path, text in _strings(card):
        for rx, label in TOKEN_PATTERNS:
            if rx.search(text):
                sec.add("error", "leaked-secret", f"string looks like a {label}", path,
                        "cards are public (spec: MUST NOT include credentials); revoke it and use a "
                        "{variable} with isSecret: true")
                break

    for i, icon in enumerate(card.get("icons") or []):
        if isinstance(icon, dict) and isinstance(icon.get("src"), str) and icon["src"].startswith("http://"):
            sec.add("warn", "icon-insecure", "icon is served over plain http", f"/icons/{i}/src")

    remotes = card.get("remotes")
    if not isinstance(remotes, list) or not remotes:
        sec.add("warn", "no-remotes", "card has no remotes, so a client learns nothing about where to connect",
                "/remotes", "Server Cards describe remote connectivity; add a streamable-http remote")
        return
    card_origin = origin(card_url) if card_url and card_url.startswith(("http://", "https://")) else None
    for i, remote in enumerate(remotes):
        if isinstance(remote, dict):
            _check_remote(remote, sec, f"/remotes/{i}", card_origin, inline, is_local_source(card_url))


def _check_remote(remote: dict[str, Any], sec: Section, where: str, card_origin: str | None,
                  inline: bool, local_card: bool) -> None:
    for key in remote:
        if key not in remote_properties() and key not in ("type", "url"):
            sec.add("warn", "unknown-field", f"remote field {key!r} is not in the v1 schema", f"{where}/{key}")
    url = remote.get("url")
    if not isinstance(url, str):
        return
    if remote.get("type") == "sse":
        sec.add("info", "sse-transport", "remote uses the deprecated HTTP+SSE transport", f"{where}/type",
                "add a streamable-http remote; keep sse only for old clients")

    # Templates: every {var} must be declared, every declared var should be used.
    raw_vars = remote.get("variables")
    declared: dict[str, Any] = raw_vars if isinstance(raw_vars, dict) else {}
    used = set(TEMPLATE.findall(url))
    for name in sorted(used - set(declared)):
        sec.add("error", "template-undeclared", f"url uses {{{name}}} but remote.variables does not declare it",
                f"{where}/url", f"declare it under \"variables\": {{\"{name}\": {{...}}}}")
    for name in sorted(set(declared) - used):
        sec.add("warn", "template-unused", f"variable {name!r} is declared but never used in url",
                f"{where}/variables/{name}")
    _check_inputs(declared, sec, f"{where}/variables")

    for j, header in enumerate(remote.get("headers") or []):
        if not isinstance(header, dict):
            continue
        hwhere = f"{where}/headers/{j}"
        raw_hvars = header.get("variables")
        hvars: dict[str, Any] = raw_hvars if isinstance(raw_hvars, dict) else {}
        value = header.get("value")
        if isinstance(value, str):
            hused = set(TEMPLATE.findall(value))
            for name in sorted(hused - set(hvars)):
                sec.add("error", "template-undeclared", f"header value uses {{{name}}} but header.variables "
                        "does not declare it", f"{hwhere}/value")
            for name in sorted(set(hvars) - hused):
                sec.add("warn", "template-unused", f"header variable {name!r} is never used in value",
                        f"{hwhere}/variables/{name}")
            if header.get("isSecret") and not hused:
                sec.add("error", "secret-literal", f"header {header.get('name')!r} is marked secret but its value "
                        "is a fixed literal published in a public card", f"{hwhere}/value",
                        "replace the literal with a {variable} the user fills in")
        _check_inputs(hvars, sec, f"{hwhere}/variables")
        if header.get("isSecret") and isinstance(header.get("default"), str) and header["default"]:
            sec.add("error", "secret-default", "secret header has a default, which publishes it",
                    f"{hwhere}/default")

    # Where it points.
    defaults = {k: v["default"] for k, v in declared.items()
                if isinstance(v, dict) and isinstance(v.get("default"), str)}
    concrete = substitute(url, defaults)
    if _host_is_private(concrete):
        sec.add("info" if local_card else "error", "private-endpoint",
                "remote points at a private or local address", f"{where}/url",
                "spec: public cards MUST NOT include internal network topology or private endpoints")
    elif concrete.startswith("http://") and not is_local_host(concrete):
        sec.add("warn", "remote-insecure", "remote endpoint is plain http", f"{where}/url")

    versions = remote.get("supportedProtocolVersions")
    if versions is None:
        sec.add("info", "versions-missing", "remote does not list supportedProtocolVersions", where,
                "listing them lets a client pick a version before connecting")
    elif isinstance(versions, list):
        for v in versions:
            if isinstance(v, str) and v in PRE_RELEASE_VERSIONS:
                sec.add("info", "version-unpublished", f"{v!r} was never a published MCP revision", where)
            elif isinstance(v, str) and v not in KNOWN_VERSIONS:
                sec.add("warn", "version-unknown", f"{v!r} is not a known MCP protocol revision", where,
                        "known: " + ", ".join(KNOWN_VERSIONS))

    if isinstance(remote.get("extensionsInfo"), dict) and remote["extensionsInfo"]:
        if inline:
            sec.add("warn", "extinfo-untrusted", "extensionsInfo in a card embedded inline in a catalog cannot be "
                    "used for security decisions (spec: clients MUST NOT rely on it)", f"{where}/extensionsInfo",
                    "host the card on the remote's own origin and reference it by url")
        elif card_origin and not TEMPLATE.search(urlsplit(url).netloc) and origin(concrete) != card_origin:
            sec.add("warn", "extinfo-untrusted", f"card origin {card_origin} differs from remote origin "
                    f"{origin(concrete)}, so clients MUST NOT rely on this extensionsInfo", f"{where}/extensionsInfo",
                    "serve the card from the remote's origin (recommended: <remote url>/server-card)")
        elif card_origin and not card_origin.startswith("https://") and not local_card:
            sec.add("warn", "extinfo-untrusted", "extensionsInfo is only trustworthy when the card is fetched "
                    "over HTTPS", f"{where}/extensionsInfo")


def _check_inputs(inputs: dict[str, Any], sec: Section, where: str) -> None:
    for name, spec in inputs.items():
        if not isinstance(spec, dict):
            continue
        if spec.get("isSecret") and isinstance(spec.get("default"), str) and spec["default"]:
            sec.add("error", "secret-default", f"secret variable {name!r} has a default, which publishes it",
                    f"{where}/{name}/default")
        if spec.get("isSecret") and isinstance(spec.get("value"), str) and spec["value"]:
            sec.add("error", "secret-literal", f"secret variable {name!r} has a fixed value", f"{where}/{name}/value")
        choices = spec.get("choices")
        default = spec.get("default")
        if isinstance(choices, list) and isinstance(default, str) and choices and default not in choices:
            sec.add("warn", "default-not-choice", f"default {default!r} is not one of choices", f"{where}/{name}")


# ---------------------------------------------------------------- HTTP behaviour of a hosted document

def check_status(resp: Response, sec: Section, what: str) -> bool:
    if resp.status == 0:
        sec.add("error", "unreachable", f"{what} could not be fetched: {resp.error}", resp.url)
        return False
    if resp.status in (401, 403):
        sec.add("error", "auth-required", f"{what} answered HTTP {resp.status}, so no client can discover it",
                resp.url, "cards are public metadata; exempt this path from your auth middleware")
        return False
    if resp.status == 404:
        sec.add("error", "not-found", f"{what} not found (HTTP 404)", resp.url)
        return False
    if not resp.ok:
        sec.add("error", "http-status", f"{what} answered HTTP {resp.status}", resp.url)
        return False
    sec.add("pass", "http-status", f"{what} answered HTTP {resp.status}")
    return True


def check_transport(resp: Response, sec: Section, requested: str) -> None:
    if resp.redirects:
        hops = " -> ".join([*resp.redirects, resp.url])
        cross = origin(resp.redirects[0]) != origin(resp.url)
        sec.add("warn" if cross else "info", "redirect",
                f"redirected {'across origins ' if cross else ''}({hops})", requested,
                "cross-origin redirects void the same-origin trust of extensionsInfo" if cross else "")
    if resp.url.startswith("http://") and not is_local_host(resp.url):
        sec.add("error", "https", "served over plain http (spec: MUST be served over HTTPS in production)", resp.url)
    elif resp.url.startswith("https://"):
        sec.add("pass", "https", "served over HTTPS")


def check_media_type(resp: Response, sec: Section, expected: str) -> None:
    got = resp.media_type
    if got == expected:
        sec.add("pass", "media-type", f"Content-Type {expected}")
    else:
        sec.add("warn", "media-type", f"Content-Type is {got or 'missing'}, expected {expected} (SHOULD)", resp.url)


def _tokens(value: str | None) -> set[str]:
    return {t.strip().lower() for t in (value or "").split(",") if t.strip()}


def check_cors(resp: Response, sec: Section, ctx: Ctx, required: bool = True) -> None:
    """``required``: the spec's CORS MUST covers hosted Server Cards; catalogs only get a note."""
    acao = resp.header("Access-Control-Allow-Origin")
    if not required:
        if acao != "*":
            sec.add("info", "cors", f"Access-Control-Allow-Origin is {acao or 'missing'}, so browser-based "
                    "clients on other origins cannot read this document", resp.url)
        return
    if acao == "*":
        sec.add("pass", "cors-origin", "Access-Control-Allow-Origin: *")
    else:
        sec.add("error", "cors-origin", f"Access-Control-Allow-Origin is {acao or 'missing'}, must be * "
                "(spec: hosted Server Card endpoints MUST include CORS headers)", resp.url,
                "add Access-Control-Allow-Origin: * to the card response")
    expose = _tokens(resp.header("Access-Control-Expose-Headers"))
    if resp.header("ETag") and not ({"etag", "*"} & expose):
        sec.add("warn", "cors-expose", "ETag is not in Access-Control-Expose-Headers, so browser clients "
                "cannot revalidate", resp.url, "add Access-Control-Expose-Headers: ETag")
    elif resp.header("ETag"):
        sec.add("pass", "cors-expose", "ETag is exposed to browsers")

    # A browser revalidating with If-None-Match triggers a preflight; that is where Allow-* matter.
    pre = fetch(resp.url, method="OPTIONS", timeout=ctx.timeout, insecure=ctx.insecure, max_redirects=0, headers={
        "Origin": "https://cardcheck.invalid",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "if-none-match",
    })
    methods = _tokens(pre.header("Access-Control-Allow-Methods"))
    allowed = _tokens(pre.header("Access-Control-Allow-Headers"))
    pre_origin = pre.header("Access-Control-Allow-Origin")
    problems = []
    if not pre.ok:
        problems.append(f"preflight answered HTTP {pre.status or pre.error}")
    if pre_origin not in ("*", "https://cardcheck.invalid"):
        problems.append(f"Allow-Origin {pre_origin or 'missing'}")
    if not ({"get", "*"} & methods):
        problems.append(f"Allow-Methods {pre.header('Access-Control-Allow-Methods') or 'missing'}")
    if not ({"if-none-match", "*"} & allowed):
        problems.append(f"Allow-Headers {pre.header('Access-Control-Allow-Headers') or 'missing'} lacks If-None-Match")
    if problems:
        sec.add("warn", "cors-preflight", "CORS preflight for a conditional GET fails: " + "; ".join(problems),
                resp.url, "answer OPTIONS with Access-Control-Allow-Methods: GET and "
                "Access-Control-Allow-Headers: Content-Type, If-None-Match")
    else:
        sec.add("pass", "cors-preflight", "CORS preflight allows GET with If-None-Match")


def check_caching(resp: Response, sec: Section, ctx: Ctx, accept: str) -> None:
    cc = resp.header("Cache-Control")
    directives = _tokens(cc)
    if not cc:
        sec.add("warn", "cache-control", "no Cache-Control header (SHOULD: public, max-age=3600)", resp.url)
    elif "no-store" in directives or "no-cache" in directives:
        sec.add("warn", "cache-control", f"Cache-Control: {cc} defeats caching of public metadata", resp.url)
    elif not any(d.startswith(("max-age=", "s-maxage=")) for d in directives):
        sec.add("warn", "cache-control", f"Cache-Control: {cc} has no max-age", resp.url)
    else:
        sec.add("pass", "cache-control", f"Cache-Control: {cc}")
    etag = resp.header("ETag")
    if not etag:
        sec.add("warn", "etag", "no ETag header (SHOULD), so clients re-download unchanged cards", resp.url)
        return
    sec.add("pass", "etag", "ETag present")
    again = ctx.get(resp.url, accept, {"If-None-Match": etag})
    if again.status == 304:
        sec.add("pass", "conditional-get", "If-None-Match returns 304 Not Modified")
    else:
        sec.add("warn", "conditional-get", f"If-None-Match with the current ETag answered HTTP {again.status} "
                "instead of 304 (SHOULD honor)", resp.url)


# ---------------------------------------------------------------- catalogs

AIR_ID = re.compile(r"^urn:air:([^:]+):([^:]+):(.+)$")


def check_catalog_document(doc: Any, sec: Section, catalog_url: str | None) -> list[dict[str, Any]]:
    """Validate an AI Catalog and return its MCP Server Card entries."""
    if not isinstance(doc, dict):
        sec.add("error", "catalog-shape", "catalog is not a JSON object")
        return []
    sec.data = doc
    if not isinstance(doc.get("specVersion"), str):
        sec.add("warn", "catalog-spec-version", "catalog has no specVersion string", "/specVersion")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        sec.add("error", "catalog-entries", "catalog has no entries array", "/entries")
        return []
    host = (urlsplit(catalog_url).hostname or "").lower() if catalog_url else ""
    cards: list[dict[str, Any]] = []
    others: list[str] = []
    for i, e in enumerate(entries):
        where = f"/entries/{i}"
        if not isinstance(e, dict):
            sec.add("error", "catalog-entry", "entry is not an object", where)
            continue
        ident, etype = e.get("identifier"), e.get("type")
        if not isinstance(ident, str) or not ident:
            sec.add("error", "catalog-entry", "entry has no identifier", where)
        if not isinstance(etype, str):
            sec.add("error", "catalog-entry", "entry has no type", where)
            continue
        if etype != CARD_TYPE:
            others.append(f"{etype} ({ident})")
            continue
        has_url, has_data = "url" in e, "data" in e
        if has_url == has_data:
            sec.add("error", "catalog-entry", "MCP entry must carry exactly one of url or data", where)
            continue
        if isinstance(ident, str):
            m = AIR_ID.match(ident)
            if not m:
                sec.add("info", "air-identifier", f"identifier {ident!r} is not in urn:air:publisher:namespace:name "
                        "form", f"{where}/identifier", "open or federated catalogs use the domain-anchored urn:air format")
            elif host and m.group(1).lower() not in (host, host.removeprefix("www.")):
                sec.add("info", "air-publisher", f"identifier publisher {m.group(1)!r} differs from catalog host "
                        f"{host!r}", f"{where}/identifier")
        if has_url and not (isinstance(e["url"], str) and e["url"].startswith(("https://", "http://"))):
            sec.add("error", "catalog-entry", "entry url is not an http(s) URL", f"{where}/url")
            continue
        cards.append({**e, "_where": where})
    n = len(cards)
    if n:
        sec.add("pass", "catalog-entries", f"{n} MCP Server Card entr{'y' if n == 1 else 'ies'}")
    else:
        sec.add("warn", "catalog-no-mcp", "catalog lists no MCP Server Card entries", "/entries")
    if others:
        sec.add("info", "catalog-other", f"{len(others)} non-MCP entr{'y' if len(others) == 1 else 'ies'}: "
                + "; ".join(others))
    return cards


def check_recommended_location(card: dict[str, Any], card_url: str, sec: Section, ctx: Ctx) -> None:
    """Can a client that only knows the MCP endpoint URL find this card at <url>/server-card?"""
    for i, remote in enumerate(card.get("remotes") or []):
        if not isinstance(remote, dict) or remote.get("type") != "streamable-http":
            continue
        url = remote.get("url")
        if not isinstance(url, str) or TEMPLATE.search(url):
            continue
        guess = url.rstrip("/") + "/server-card"
        if guess == card_url:
            sec.add("pass", "card-location", "card is at the reserved <streamable-http-url>/server-card")
            return
        resp = ctx.get(guess, CARD_TYPE)
        if resp.ok:
            sec.add("pass", "card-location", f"card also served at {guess}")
        else:
            sec.add("info", "card-location", f"no card at the reserved {guess} (HTTP {resp.status or resp.error})",
                    f"/remotes/{i}/url", "clients that only know your MCP URL look there")
        return


__all__ = [
    "CARD_TYPE", "CATALOG_TYPE", "Ctx", "check_caching", "check_card_document", "check_catalog_document",
    "check_cors", "check_media_type", "check_recommended_location", "check_status", "check_transport",
    "is_local_source", "parse_json", "substitute",
]
