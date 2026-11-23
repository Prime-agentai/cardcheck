"""Census: lint the reserved <url>/server-card of every remote in the official MCP Registry.

    PYTHONPATH=src python3 scripts/census.py --out docs/census.json

Only public, non-templated streamable-http remotes are probed, once each, with no credentials.
Nothing is connected to beyond the card URL itself (no --live), so the census sends a handful of
GET/OPTIONS requests per server and nothing else.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from cardcheck.checks import Ctx
from cardcheck.fetch import USER_AGENT
from cardcheck.lint import Options, run

REGISTRY = "https://registry.modelcontextprotocol.io/v0.1/servers"


def registry_remotes(limit_pages: int) -> dict[str, str]:
    """url -> registry name, latest versions only."""
    out: dict[str, str] = {}
    cursor: str | None = None
    for _ in range(limit_pages):
        q = {"limit": "100", "version": "latest"}
        if cursor:
            q["cursor"] = cursor
        req = urllib.request.Request(f"{REGISTRY}?{urllib.parse.urlencode(q)}", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            page = json.load(resp)
        for item in page.get("servers", []):
            server = item.get("server", {})
            for r in server.get("remotes") or []:
                url = r.get("url", "")
                if r.get("type") == "streamable-http" and url.startswith("https://") and "{" not in url:
                    out.setdefault(url.rstrip("/"), server.get("name", "?"))
        cursor = (page.get("metadata") or {}).get("nextCursor")
        if not cursor:
            break
    return out


DRAFT_KEYS = {"serverInfo", "protocolVersion", "transport", "capabilities", "tools", "protocol"}


def shape(doc: dict[str, Any]) -> str:
    """What the JSON at <url>/server-card actually is."""
    schema = str(doc.get("$schema", ""))
    if schema == "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json":
        return "v1-card"
    if "server.schema.json" in schema:
        return "registry-server-json"
    if "card" in schema:
        return "other-card-schema"
    if DRAFT_KEYS & set(doc):
        return "pre-final-draft"
    if "remotes" in doc and "name" in doc:
        return "card-without-schema"
    return "not-a-card"


def probe(url: str, timeout: float) -> dict[str, Any]:
    res = run(url, Options(ctx=Ctx(timeout=timeout)))
    sec = res.report.sections[0]
    status = next((f.code for f in sec.findings if f.code in
                   ("auth-required", "not-found", "unreachable", "http-status")), "")
    served = bool(res.cards)
    doc = res.cards[0].card if served else {}
    return {
        "shape": shape(doc) if served else "",
        "media_type": next((f.message.split("Content-Type ")[-1].split(",")[0] for f in sec.findings
                            if f.code == "media-type"), ""),
        "keys": sorted(doc)[:20],
        "url": url,
        "served": served,
        "status": status if not served else "card",
        "errors": sorted({f.code for f in sec.findings if f.level == "error"}),
        "warnings": sorted({f.code for f in sec.findings if f.level == "warn"}),
        "notes": sorted({f.code for f in sec.findings if f.level == "info"}),
        "detail": [f.message for f in sec.findings if f.level in ("error", "warn")][:8],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--pages", type=int, default=100)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--reprobe", help="re-lint only the URLs that served JSON in an earlier census file")
    args = ap.parse_args()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if args.reprobe:
        prev = json.load(open(args.reprobe))["rows"]
        remotes = {r["url"]: r["registry_name"] for r in prev if r["served"]}
    else:
        remotes = registry_remotes(args.pages)
    print(f"{len(remotes)} unique public streamable-http remotes", file=sys.stderr)
    with ThreadPoolExecutor(args.workers) as pool:
        rows = list(pool.map(lambda u: {**probe(u, args.timeout), "registry_name": remotes[u]}, sorted(remotes)))
    served = [r for r in rows if r["served"]]
    cards = [r for r in served if r["shape"] != "not-a-card"]
    v1 = [r for r in served if r["shape"] == "v1-card"]
    summary = {
        "started": started,
        "remotes_probed": len(rows),
        "status": collections.Counter(r["status"] for r in rows),
        "json_served": len(served),
        "shapes": collections.Counter(r["shape"] for r in served),
        "cards": len(cards),
        "v1_cards": len(v1),
        "v1_clean": sum(1 for r in v1 if not r["errors"] and not r["warnings"]),
        "v1_with_errors": sum(1 for r in v1 if r["errors"]),
        "v1_with_warnings_only": sum(1 for r in v1 if r["warnings"] and not r["errors"]),
        "v1_error_codes": collections.Counter(c for r in v1 for c in r["errors"]),
        "v1_warning_codes": collections.Counter(c for r in v1 for c in r["warnings"]),
        "all_cards_error_codes": collections.Counter(c for r in cards for c in r["errors"]),
    }
    with open(args.out, "w") as f:
        json.dump({"summary": summary, "rows": rows}, f, indent=1)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
