"""Live drift check: connect to each remote and compare what the server says with what the card says.

The spec: a card "SHOULD accurately reflect the server's runtime behavior" and clients "SHOULD verify
a Server Card's claims against the live connection". This module does the client's half so a
publisher can see the result before a client does.

For each claimed protocol version we ask the server for exactly that version: ``server/discover``
for the stateless 2026-07-28 revision, ``initialize`` for the legacy ones. A legacy server that
answers ``initialize`` with a different version has refused the one the card claims. Sessions the
legacy handshake opens are closed with ``DELETE``.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .checks import KNOWN_VERSIONS, TEMPLATE, Ctx, substitute
from .fetch import USER_AGENT
from .report import Section

MODERN = "2026-07-28"
LEGACY = tuple(v for v in KNOWN_VERSIONS if v != MODERN)
CLIENT_INFO = {"name": "cardcheck", "version": __version__}


@dataclass
class Answer:
    status: int
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    session: str | None = None
    problem: str | None = None  # transport-level failure description


@dataclass
class LiveFacts:
    reachable: bool = False
    auth_required: bool = False
    modern: bool = False
    legacy_accepted: list[str] = field(default_factory=list)
    legacy_refused: list[tuple[str, str]] = field(default_factory=list)  # (asked, got)
    server_info: dict[str, Any] = field(default_factory=dict)


def _messages(body: bytes, ctype: str) -> list[dict[str, Any]]:
    text = body.decode("utf-8", errors="replace")
    if "text/event-stream" in ctype:
        out: list[dict[str, Any]] = []
        data: list[str] = []
        for line in [*text.splitlines(), ""]:
            if line == "":
                if data:
                    try:
                        msg = json.loads("\n".join(data))
                    except json.JSONDecodeError:
                        msg = None
                    if isinstance(msg, dict):
                        out.append(msg)
                    data = []
            elif line.startswith("data:"):
                data.append(line[6:] if line[5:6] == " " else line[5:])
        return out
    try:
        msg = json.loads(text)
    except json.JSONDecodeError:
        return []
    return [msg] if isinstance(msg, dict) else []


class Prober:
    def __init__(self, url: str, headers: dict[str, str], ctx: Ctx) -> None:
        self.url = url
        self.headers = headers
        self.ctx = ctx

    def _post(self, body: dict[str, Any], extra: dict[str, str]) -> Answer:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                "User-Agent": USER_AGENT, **self.headers, **extra}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.ctx.timeout) as resp:
                ctype = resp.headers.get("Content-Type", "")
                session = resp.headers.get("Mcp-Session-Id")
                raw = resp.read(2_000_000)
                status = resp.status
        except urllib.error.HTTPError as e:
            ctype = e.headers.get("Content-Type", "")
            session = None
            raw = e.read(200_000)
            status = e.code
        except (urllib.error.URLError, OSError, ValueError) as e:
            return Answer(0, problem=str(getattr(e, "reason", e)))
        for msg in _messages(raw, ctype):
            if msg.get("id") == body["id"] or "result" in msg or "error" in msg:
                res, err = msg.get("result"), msg.get("error")
                return Answer(status, res if isinstance(res, dict) else None,
                              err if isinstance(err, dict) else None, session)
        snippet = raw[:160].decode("utf-8", errors="replace").strip()
        return Answer(status, session=session, problem=f"HTTP {status}, no JSON-RPC response ({snippet!r})")

    def _close(self, session: str | None, version: str) -> None:
        if not session:
            return
        req = urllib.request.Request(self.url, method="DELETE", headers={
            "User-Agent": USER_AGENT, "Mcp-Session-Id": session, "MCP-Protocol-Version": version, **self.headers})
        try:
            urllib.request.urlopen(req, timeout=self.ctx.timeout).close()
        except (urllib.error.URLError, OSError, ValueError):
            pass

    def discover(self) -> Answer:
        body = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}
        return self._post(body, {"MCP-Protocol-Version": MODERN, "Mcp-Method": "server/discover"})

    def initialize(self, version: str) -> Answer:
        body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": version, "capabilities": {}, "clientInfo": CLIENT_INFO}}
        ans = self._post(body, {})
        self._close(ans.session, version)
        return ans


def probe(url: str, headers: dict[str, str], claimed: list[str], ctx: Ctx) -> LiveFacts:
    p = Prober(url, headers, ctx)
    facts = LiveFacts()
    d = p.discover()
    if d.status in (401, 403):
        facts.auth_required = True
        return facts
    if d.status == 0:
        return facts
    facts.reachable = True
    if d.result is not None:
        facts.modern = True
        meta = d.result.get("_meta")
        info = meta.get("io.modelcontextprotocol/serverInfo") if isinstance(meta, dict) else None
        if isinstance(info, dict):
            facts.server_info = info
    asks = [v for v in claimed if v in LEGACY] or ([] if facts.modern and claimed else ["2025-11-25"])
    for v in asks:
        a = p.initialize(v)
        if a.status in (401, 403):
            facts.auth_required = True
            break
        got = a.result.get("protocolVersion") if a.result else None
        if a.result is not None and got == v:
            facts.legacy_accepted.append(v)
            info = a.result.get("serverInfo")
            if isinstance(info, dict) and not facts.server_info:
                facts.server_info = info
        else:
            reason = str(got) if got else (a.error or {}).get("message") or a.problem or f"HTTP {a.status}"
            facts.legacy_refused.append((v, str(reason)[:160]))
    return facts


def check_live(card: dict[str, Any], sec: Section, ctx: Ctx, values: dict[str, str],
               headers: dict[str, str]) -> None:
    remotes = [r for r in card.get("remotes") or [] if isinstance(r, dict)]
    for i, remote in enumerate(remotes):
        where = f"/remotes/{i}"
        url = remote.get("url")
        if not isinstance(url, str):
            continue
        if remote.get("type") != "streamable-http":
            sec.add("info", "live-skipped", f"live check covers streamable-http only (remote is {remote.get('type')})", where)
            continue
        raw_vars = remote.get("variables")
        declared: dict[str, Any] = raw_vars if isinstance(raw_vars, dict) else {}
        defaults = {k: v["default"] for k, v in declared.items()
                    if isinstance(v, dict) and isinstance(v.get("default"), str)}
        concrete = substitute(url, {**defaults, **values})
        if TEMPLATE.search(concrete):
            missing = ", ".join(TEMPLATE.findall(concrete))
            sec.add("info", "live-skipped", f"url needs variables ({missing}); pass --var NAME=VALUE to check it live", where)
            continue
        raw_versions = remote.get("supportedProtocolVersions")
        claimed = [v for v in raw_versions if isinstance(v, str)] if isinstance(raw_versions, list) else []
        facts = probe(concrete, headers, claimed, ctx)
        _judge(card, facts, claimed, sec, where, concrete)


def _judge(card: dict[str, Any], facts: LiveFacts, claimed: list[str], sec: Section, where: str, url: str) -> None:
    if facts.auth_required and not facts.server_info:
        sec.add("info", "live-auth", f"{url} needs credentials, so the drift check was skipped", where,
                "pass --header 'Authorization: Bearer ...' to compare the card with the live server")
        return
    if not facts.reachable:
        sec.add("warn", "live-unreachable", f"could not reach {url}", where)
        return
    if MODERN in claimed:
        if facts.modern:
            sec.add("pass", "live-version", f"server/discover confirms {MODERN}")
        else:
            sec.add("warn", "live-version", f"card claims {MODERN} but server/discover failed", where,
                    "spec: an overstated version can steer clients to a weaker configuration")
    for v, got in facts.legacy_refused:
        if v in claimed:
            sec.add("warn", "live-version", f"card claims {v} but the server answered initialize with {got}", where,
                    "remove versions the server does not accept, or accept them")
    for v in facts.legacy_accepted:
        if v in claimed:
            sec.add("pass", "live-version", f"initialize confirms {v}")
    if not claimed:
        seen = ([MODERN] if facts.modern else []) + facts.legacy_accepted
        if seen:
            sec.add("info", "live-version", f"server speaks {', '.join(seen)}; the card could list "
                    "supportedProtocolVersions", where)
    elif facts.modern and MODERN not in claimed:
        sec.add("info", "live-version", f"server also answers server/discover ({MODERN}) but the card does not "
                "list it", where)

    info = facts.server_info
    if not info:
        sec.add("info", "live-serverinfo", "server returned no serverInfo to compare", where)
        return
    cv, lv = card.get("version"), info.get("version")
    if isinstance(cv, str) and isinstance(lv, str):
        if cv == lv:
            sec.add("pass", "live-drift", f"version {cv} matches serverInfo")
        else:
            sec.add("warn", "live-drift", f"card version {cv!r} but the live server reports {lv!r}", where,
                    "regenerate the card from the running build (clients prefer the live value)")
    cn, ln = card.get("name"), info.get("name")
    if isinstance(cn, str) and isinstance(ln, str):
        if cn == ln:
            sec.add("pass", "live-drift", f"name {cn} matches serverInfo")
        else:
            sec.add("info", "live-name", f"card name {cn!r}, serverInfo.name {ln!r}", where,
                    "the spec lists serverInfo.name among values that SHOULD NOT contradict the card")
    ct, lt = card.get("title"), info.get("title")
    if isinstance(ct, str) and isinstance(lt, str) and ct != lt:
        sec.add("info", "live-title", f"card title {ct!r}, serverInfo.title {lt!r}", where)
