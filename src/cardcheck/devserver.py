"""A local fixture: an AI Catalog, a Server Card and a tiny MCP endpoint, each breakable on demand.

``cardcheck dev-server`` serves a fully conformant setup. Each ``--break`` knob violates one rule,
so you can see what a finding looks like, and the test suite proves every rule fires.
"""

from __future__ import annotations

import hashlib
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .schema import SCHEMA_URL

BREAKS = {
    "auth-card": "card endpoint answers 401 (auth middleware covers it)",
    "no-cors": "card has no Access-Control-Allow-Origin",
    "no-expose": "ETag is not exposed to browsers",
    "no-preflight": "OPTIONS on the card answers 405",
    "no-cache": "no Cache-Control, no ETag",
    "no-304": "ETag present but If-None-Match is ignored",
    "wrong-type": "card served as application/json",
    "unknown-field": "card carries a non-schema top-level field",
    "leak-secret": "card publishes a literal bearer token",
    "bad-schema": "card name is not reverse-DNS and description is missing",
    "drift-version": "server reports a different version than the card",
    "overclaim": "card claims 2024-11-05 but the server refuses it",
    "card-redirect": "catalog points at a URL that redirects to the card",
    "inline-extinfo": "catalog embeds a card with extensionsInfo inline",
}

SUPPORTED_LEGACY = ("2025-06-18", "2025-11-25")
MODERN = "2026-07-28"


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    breaks: frozenset[str]

    def server_bind(self) -> None:  # skip getfqdn(): it stalls on macOS CI runners
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    @property
    def base(self) -> str:
        return f"http://{self.server_name}:{self.server_port}"


def card(base: str, breaks: frozenset[str]) -> dict[str, Any]:
    versions = [*SUPPORTED_LEGACY, MODERN]
    if "overclaim" in breaks:
        versions = ["2024-11-05", *versions]
    c: dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "name": "dev.cardcheck/fixture",
        "version": "1.4.0",
        "title": "cardcheck fixture",
        "description": "Local fixture server for cardcheck.",
        "remotes": [{
            "type": "streamable-http",
            "url": f"{base}/mcp",
            "supportedProtocolVersions": versions,
            "headers": [{
                "name": "Authorization",
                "description": "Optional token; the fixture accepts any.",
                "isRequired": False,
                "isSecret": True,
                "value": "Bearer {token}",
                "variables": {"token": {"description": "Fixture token", "isSecret": True}},
            }],
        }],
    }
    if "unknown-field" in breaks:
        c["transport"] = {"type": "streamable-http", "endpoint": f"{base}/mcp"}
    if "leak-secret" in breaks:
        hdr = c["remotes"][0]["headers"][0]
        hdr["value"] = "Bearer " + "live" + "_" + "x" * 32  # built at runtime: no token-shaped literal in source
        hdr.pop("variables")
    if "bad-schema" in breaks:
        c["name"] = "fixture"
        del c["description"]
    return c


def catalog(base: str, breaks: frozenset[str]) -> dict[str, Any]:
    url = f"{base}/old-card" if "card-redirect" in breaks else f"{base}/mcp/server-card"
    entries: list[dict[str, Any]] = [{
        "identifier": "urn:air:127.0.0.1:mcp:fixture",
        "type": "application/mcp-server-card+json",
        "url": url,
    }]
    if "inline-extinfo" in breaks:
        inline = card(base, frozenset())
        inline["name"] = "dev.cardcheck/inline"
        inline["remotes"][0]["extensionsInfo"] = {"io.modelcontextprotocol/events": {"egressIpRanges": ["203.0.113.0/24"]}}
        entries.append({"identifier": "urn:air:127.0.0.1:mcp:inline", "type": "application/mcp-server-card+json",
                        "data": inline})
    return {"specVersion": "1.0", "entries": entries}


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str]) -> None:
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _card_headers(self, etag: str) -> dict[str, str]:
        b = self.server.breaks
        h = {"Content-Type": "application/json" if "wrong-type" in b else "application/mcp-server-card+json"}
        if "no-cors" not in b:
            h["Access-Control-Allow-Origin"] = "*"
            if "no-expose" not in b:
                h["Access-Control-Expose-Headers"] = "ETag"
        if "no-cache" not in b:
            h["Cache-Control"] = "public, max-age=3600"
            h["ETag"] = etag
        return h

    def do_OPTIONS(self) -> None:  # noqa: N802
        b = self.server.breaks
        if self.path == "/mcp/server-card" and "no-preflight" not in b and "no-cors" not in b:
            self._send(204, b"", {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET",
                                  "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
                                  "Access-Control-Max-Age": "600"})
        else:
            self._send(405, b"", {"Allow": "GET"})

    def do_GET(self) -> None:  # noqa: N802
        b, base = self.server.breaks, self.server.base
        if self.path == "/.well-known/ai-catalog.json":
            body = json.dumps(catalog(base, b)).encode()
            self._send(200, body, {"Content-Type": "application/ai-catalog+json", "Access-Control-Allow-Origin": "*"})
        elif self.path == "/old-card":
            self._send(301, b"", {"Location": "/mcp/server-card"})
        elif self.path == "/mcp/server-card":
            if "auth-card" in b:
                self._send(401, b'{"error":"unauthorized"}', {"Content-Type": "application/json",
                                                             "WWW-Authenticate": "Bearer"})
                return
            body = json.dumps(card(base, b), indent=2).encode()
            etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
            if self.headers.get("If-None-Match") == etag and "no-304" not in b and "no-cache" not in b:
                self._send(304, b"", self._card_headers(etag))
            else:
                self._send(200, body, self._card_headers(etag))
        elif self.path == "/mcp":
            self._send(405, b"", {"Allow": "POST, DELETE"})
        else:
            self._send(404, b"not found", {"Content-Type": "text/plain"})

    do_HEAD = do_GET

    def do_DELETE(self) -> None:  # noqa: N802
        self._send(204 if self.path == "/mcp" else 404, b"", {})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._send(404, b"", {})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            msg = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            self._send(400, b"bad json", {"Content-Type": "text/plain"})
            return
        version = "9.9.9" if "drift-version" in self.server.breaks else "1.4.0"
        info = {"name": "dev.cardcheck/fixture", "version": version, "title": "cardcheck fixture"}
        method, mid = msg.get("method"), msg.get("id")
        if method == "server/discover":
            if self.headers.get("MCP-Protocol-Version") != MODERN or self.headers.get("Mcp-Method") != method:
                self._json(400, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32020, "message": "header mismatch"}})
                return
            self._json(200, {"jsonrpc": "2.0", "id": mid, "result": {
                "supportedVersions": [MODERN], "capabilities": {"tools": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo": info}}})
        elif method == "initialize":
            asked = (msg.get("params") or {}).get("protocolVersion")
            got = asked if asked in SUPPORTED_LEGACY else SUPPORTED_LEGACY[-1]
            self._json(200, {"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": got, "capabilities": {"tools": {}}, "serverInfo": info}},
                {"Mcp-Session-Id": "fixture-session"})
        else:
            self._json(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})

    def _json(self, status: int, obj: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(obj).encode(), {"Content-Type": "application/json", **(extra or {})})


class DevServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0, breaks: frozenset[str] = frozenset()) -> None:
        unknown = breaks - set(BREAKS)
        if unknown:
            raise ValueError(f"unknown --break {', '.join(sorted(unknown))}; choose from {', '.join(BREAKS)}")
        self.httpd = _Server((host, port), _Handler)
        self.httpd.breaks = breaks
        self._thread: threading.Thread | None = None

    @property
    def base(self) -> str:
        return self.httpd.base

    def start(self) -> DevServer:
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        self.httpd.serve_forever()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def __enter__(self) -> DevServer:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
