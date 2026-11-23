"""HTTP fetching that records what a linter needs: every redirect hop, the raw headers, the body."""

from __future__ import annotations

import http.client
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from . import __version__

MAX_BODY = 1_000_000
USER_AGENT = f"cardcheck/{__version__} (+https://github.com/Prime-agentai/cardcheck)"
CARD_TYPE = "application/mcp-server-card+json"
CATALOG_TYPE = "application/ai-catalog+json"


@dataclass
class Response:
    url: str  # final URL after redirects
    status: int
    headers: Message
    body: bytes
    redirects: list[str] = field(default_factory=list)  # URLs that answered with a 3xx
    error: str | None = None  # network error, when status == 0

    def header(self, name: str) -> str | None:
        v = self.headers.get(name)
        return None if v is None else str(v)

    @property
    def media_type(self) -> str:
        ct = self.header("Content-Type") or ""
        return ct.split(";", 1)[0].strip().lower()

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def origin(url: str) -> str:
    p = urlsplit(url)
    port = p.port
    default = {"https": 443, "http": 80}.get(p.scheme)
    host = (p.hostname or "").lower()
    return f"{p.scheme}://{host}" + (f":{port}" if port and port != default else "")


def is_local_host(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


def fetch(url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
          timeout: float = 15.0, max_redirects: int = 5, insecure: bool = False) -> Response:
    """Fetch ``url`` following up to ``max_redirects`` redirects by hand, so each hop is visible."""
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    redirects: list[str] = []
    current = url
    for _ in range(max_redirects + 1):
        req = urllib.request.Request(current, method=method, headers=hdrs)
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(MAX_BODY + 1)
                return Response(current, resp.status, resp.headers, body[:MAX_BODY], redirects)
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                redirects.append(current)
                current = urljoin(current, e.headers["Location"])
                e.close()
                continue
            try:
                body = e.read(MAX_BODY)
            except (OSError, http.client.HTTPException):
                body = b""
            return Response(current, e.code, e.headers, body, redirects)
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            reason = getattr(e, "reason", e)
            return Response(current, 0, Message(), b"", redirects, error=str(reason))
    return Response(current, 0, Message(), b"", redirects, error=f"more than {max_redirects} redirects")


def read_local(path: str) -> Response:
    p = Path(path)
    msg = Message()
    try:
        body = p.read_bytes()[:MAX_BODY]
    except OSError as e:
        return Response(p.resolve().as_uri(), 0, msg, b"", error=str(e))
    return Response(p.resolve().as_uri(), 200, msg, body)
