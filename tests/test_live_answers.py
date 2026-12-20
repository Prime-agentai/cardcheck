"""--live must tell a server that did not answer apart from a card that overstates what it speaks."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cardcheck.report import Finding
from conftest import findings, good, lint

INIT_OK = {"jsonrpc": "2.0", "id": 1, "result": {
    "protocolVersion": "2025-11-25", "serverInfo": {"name": "com.example/weather", "version": "1.2.3"}}}


class Stub(BaseHTTPRequestHandler):
    mode = "ok"
    seen: list[tuple[str, str]] = []

    def log_message(self, *a: Any) -> None:
        pass

    def _send(self, code: int, body: bytes = b"", ctype: str = "application/json", **hdrs: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in hdrs.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self) -> None:
        self._send(200)

    def do_POST(self) -> None:
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        type(self).seen.append((self.path, req["method"]))
        m = type(self).mode
        if m in ("500", "503", "429", "404"):
            return self._send(int(m), b"nope", "text/plain")
        if m == "html":
            return self._send(200, b"<html>hello</html>", "text/html")
        if m == "redirect-307-then-ok" and self.path == "/mcp":
            return self._send(307, Location="/mcp/")
        if m == "redirect-elsewhere":
            return self._send(307, Location="http://example.invalid/mcp")
        if m == "redirect-302":
            return self._send(302, Location="/other")
        if m == "mixed" and b"2025-06-18" in json.dumps(req).encode():
            return self._send(503, b"busy", "text/plain")
        if self.path == "/mcp/" or m in ("ok", "mixed"):
            if req["method"] == "initialize":
                return self._send(200, json.dumps(INIT_OK).encode())
            return self._send(200, json.dumps({"jsonrpc": "2.0", "id": 1,
                                               "error": {"code": -32601, "message": "no"}}).encode())
        return self._send(404, b"x", "text/plain")


@pytest.fixture
def stub() -> Iterator[tuple[type[Stub], str]]:
    Stub.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield Stub, f"http://127.0.0.1:{srv.server_address[1]}/mcp"
    finally:
        srv.shutdown()
        srv.server_close()


def live_findings(tmp_path: Path, url: str, versions: list[str] | None = None) -> list[Finding]:
    card = good()
    card["remotes"][0]["url"] = url
    if versions:
        card["remotes"][0]["supportedProtocolVersions"] = versions
    p = tmp_path / "card.json"
    p.write_text(json.dumps(card))
    return findings(lint(str(p), live=True))


def pairs(fs: list[Finding]) -> set[str]:
    return {f"{f.code}:{f.level}" for f in fs}


@pytest.mark.parametrize("mode", ["500", "503", "429"])
def test_server_trouble_is_not_blamed_on_the_card(stub: tuple[type[Stub], str], tmp_path: Path, mode: str) -> None:
    cls, url = stub
    cls.mode = mode
    fs = live_findings(tmp_path, url)
    assert "live-unavailable:warn" in pairs(fs)
    assert "live-version:warn" not in pairs(fs)
    assert f"HTTP {mode}" in next(f.message for f in fs if f.code == "live-unavailable")


@pytest.mark.parametrize("mode", ["404", "html", "redirect-302", "redirect-elsewhere"])
def test_url_that_is_not_an_mcp_endpoint_is_named(stub: tuple[type[Stub], str], tmp_path: Path, mode: str) -> None:
    cls, url = stub
    cls.mode = mode
    got = pairs(live_findings(tmp_path, url))
    assert "live-not-mcp:warn" in got
    assert "live-version:warn" not in got


def test_redirect_message_names_the_target(stub: tuple[type[Stub], str], tmp_path: Path) -> None:
    cls, url = stub
    cls.mode = "redirect-302"
    fs = live_findings(tmp_path, url)
    assert "redirect to /other" in next(f.message for f in fs if f.code == "live-not-mcp")


def test_same_origin_307_is_followed_with_method_and_body(stub: tuple[type[Stub], str], tmp_path: Path) -> None:
    cls, url = stub
    cls.mode = "redirect-307-then-ok"
    got = pairs(live_findings(tmp_path, url))
    assert "live-version:pass" in got
    assert ("/mcp/", "initialize") in cls.seen


def test_unanswered_version_is_not_refused_when_another_answers(stub: tuple[type[Stub], str], tmp_path: Path) -> None:
    cls, url = stub
    cls.mode = "mixed"
    fs = live_findings(tmp_path, url, ["2025-11-25", "2025-06-18"])
    assert "live-version:pass" in pairs(fs)
    assert "live-version:warn" not in pairs(fs)
    assert any(f.code == "live-version" and f.level == "info" and "2025-06-18" in f.message for f in fs)
