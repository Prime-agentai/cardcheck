"""Command line: lint, discover, add, dev-server."""

from __future__ import annotations

import argparse
import difflib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .checks import Ctx
from .devserver import BREAKS, DevServer
from .install import CLIENTS, InstallError, merge_into, plan, render
from .lint import Options, run
from .report import CODES, render_text

EPILOG = """examples:
  cardcheck lint huggingface.co                    domain: /.well-known/ai-catalog.json, then every card
  cardcheck lint https://mcp.example.com/mcp       MCP endpoint: its card at <url>/server-card
  cardcheck lint ./server-card.json                a file, before you deploy it
  cardcheck lint https://mcp.example.com/mcp --live   also compare the card with the running server
  cardcheck discover huggingface.co                list the servers a domain advertises
  cardcheck add https://mcp.notion.com/mcp --client claude --write
"""


_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # RFC 9110 field-name
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")  # anything but tab


def _pairs(items: list[str], sep: str, flag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        key, s, val = item.partition(sep)
        if not s or not key.strip():
            raise SystemExit(f"cardcheck: {flag} expects NAME{sep}VALUE, got {item!r}")
        if sep == ":":
            # A malformed header would make every --live connection fail and be reported as a
            # server problem ("live-unreachable"), so refuse it before anything is sent.
            if not _TOKEN.fullmatch(key.strip()):
                raise SystemExit(f"cardcheck: {flag} name {key.strip()!r} is not a valid HTTP header name")
            if _CONTROL.search(val):
                raise SystemExit(f"cardcheck: {flag} value for {key.strip()!r} contains a control character")
        out[key.strip()] = val.strip() if sep == ":" else val
    return out


def _ignore_codes(items: list[str]) -> set[str]:
    """--ignore with a misspelt code would silently keep every finding it meant to drop."""
    codes = {c.strip() for item in items for c in item.split(",") if c.strip()}
    unknown = sorted(codes - CODES)
    if unknown:
        guess = difflib.get_close_matches(unknown[0], sorted(CODES), n=1)
        more = f" (did you mean {guess[0]!r}?)" if guess else ""
        raise SystemExit(f"cardcheck: --ignore {unknown[0]!r} is not a finding code{more}; "
                         "see 'What it checks' in the README for the list")
    return codes


def _timeout(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not math.isfinite(value) or not 0 < value <= 3600:
        raise argparse.ArgumentTypeError(f"{text} is out of range; use a number of seconds above 0 and at most 3600")
    return value


def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"{text} is out of range; ports run from 0 to 65535")
    return value


def _target(text: str) -> str:
    if not text.strip():
        raise argparse.ArgumentTypeError("the target is empty; give a domain, URL or file")
    return text


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("target", type=_target, help="domain, catalog URL, card URL, MCP endpoint URL, or a local JSON file")
    p.add_argument("--var", action="append", default=[], metavar="NAME=VALUE", help="fill a {variable} in a remote")
    p.add_argument("--timeout", type=_timeout, default=15.0, help="seconds per HTTP request (default 15)")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cardcheck", description="Lint, discover and install MCP Server Cards "
                                 "(SEP-2127) and AI Catalogs.", epilog=EPILOG,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"cardcheck {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    lp = sub.add_parser("lint", help="check a card or catalog against the spec")
    _common(lp)
    lp.add_argument("--live", action="store_true", help="connect to each remote and report drift from the card")
    lp.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'",
                    help="send this header on --live connections (never on card fetches)")
    lp.add_argument("--json", action="store_true", help="machine-readable report")
    lp.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    lp.add_argument("--ignore", action="append", default=[], metavar="CODE", help="drop findings with this code")
    lp.add_argument("-v", "--verbose", action="store_true", help="list passed checks too")

    dp = sub.add_parser("discover", help="list the MCP servers a domain or URL advertises")
    _common(dp)
    dp.add_argument("--json", action="store_true")

    ip = sub.add_parser("add", help="turn a card into client config (secrets become env/input references)")
    _common(ip)
    ip.add_argument("--client", choices=CLIENTS, required=True)
    ip.add_argument("--name", help="server name in the client config (default: from the card title)")
    ip.add_argument("--remote", type=int, help="which remote to use (default: first streamable-http)")
    ip.add_argument("--pick", help="when a catalog lists several cards, the card name to use")
    ip.add_argument("--include-optional", action="store_true", help="also configure optional headers")
    ip.add_argument("--write", action="store_true", help="merge into the project file (.mcp.json, "
                    ".cursor/mcp.json, .vscode/mcp.json) instead of printing")
    ip.add_argument("--force", action="store_true", help="replace an existing server of the same name")

    sp = sub.add_parser("dev-server", help="serve a conformant (or deliberately broken) catalog, card and MCP endpoint")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=_port, default=8765)
    sp.add_argument("--break", dest="breaks", action="append", default=[], choices=sorted(BREAKS),
                    metavar="KNOB", help="violate one rule: " + ", ".join(sorted(BREAKS)))
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "dev-server":
        return _dev_server(args)
    ctx = Ctx(timeout=args.timeout, insecure=args.insecure)
    values = _pairs(args.var, "=", "--var")
    if args.cmd == "lint":
        opts = Options(live=args.live, values=values, headers=_pairs(args.header, ":", "--header"), ctx=ctx)
        ignore = _ignore_codes(args.ignore)
        report = run(args.target, opts).report.filtered(ignore)
        print(report.to_json() if args.json else render_text(report, verbose=args.verbose))
        return report.exit_code(args.strict)
    result = run(args.target, Options(values=values, ctx=ctx))
    if args.cmd == "discover":
        return _discover(result, args.json)
    return _add(result, args, values)


def _discover(result: object, as_json: bool) -> int:
    from .lint import Result
    assert isinstance(result, Result)
    rows: list[dict[str, Any]] = []
    for fc in result.cards:
        c = fc.card
        for r in c.get("remotes") or [{}]:
            if not isinstance(r, dict):
                continue
            headers = [h for h in r.get("headers") or [] if isinstance(h, dict)]
            rows.append({
                "name": c.get("name"), "title": c.get("title"), "version": c.get("version"),
                "type": r.get("type"), "url": r.get("url"),
                "needs": [h.get("name") for h in headers if h.get("isRequired")],
                "optional": [h.get("name") for h in headers if not h.get("isRequired")],
                "versions": r.get("supportedProtocolVersions"), "source": fc.source,
            })
    errors = result.report.count("error")
    if as_json:
        print(json.dumps({"servers": rows, "errors": errors}, indent=2))
    elif not rows:
        print(f"no MCP Server Cards found for {result.report.target}")
        for s in result.report.sections:
            for f in s.findings:
                if f.level == "error":
                    print(f"  {f.code}: {f.message}")
    else:
        for row in rows:
            title = f" — {row['title']}" if row["title"] else ""
            print(f"{row['name']}{title}  v{row['version']}")
            print(f"  {row['type']}  {row['url']}")
            if row["needs"]:
                print(f"  requires header(s): {', '.join(map(str, row['needs']))}")
            if row["optional"]:
                print(f"  optional header(s): {', '.join(map(str, row['optional']))}")
            if row["versions"]:
                print(f"  protocol: {', '.join(row['versions'])}")
            print(f"  card: {row['source']}")
        if errors:
            print(f"\n{errors} conformance error(s); run: cardcheck lint {result.report.target}")
    return 0 if rows else 1


def _add(result: object, args: argparse.Namespace, values: dict[str, str]) -> int:
    from .lint import Result
    assert isinstance(result, Result)
    cards = result.cards
    if args.pick:
        cards = [fc for fc in cards if fc.card.get("name") == args.pick]
    if not cards:
        print(f"cardcheck: no usable Server Card at {args.target}" + (f" named {args.pick!r}" if args.pick else ""),
              file=sys.stderr)
        for s in result.report.sections:
            for f in s.findings:
                if f.level == "error":
                    print(f"  {f.code}: {f.message}", file=sys.stderr)
        return 1
    if len(cards) > 1:
        names = ", ".join(str(fc.card.get("name")) for fc in cards)
        print(f"cardcheck: {len(cards)} cards found ({names}); choose one with --pick NAME", file=sys.stderr)
        return 2
    try:
        p = plan(cards[0].card, remote_index=args.remote, name=args.name, values=values,
                 include_optional=args.include_optional)
        doc, project_file = render(p, args.client)
        if args.write and project_file:
            outcome = merge_into(Path(project_file), doc if isinstance(doc, dict) else {}, force=args.force)
            print(f"{outcome} {p.name!r} in {project_file}")
        else:
            if args.write:
                print("# codex reads ~/.codex/config.toml; cardcheck prints it rather than edit a global file",
                      file=sys.stderr)
            print(doc if isinstance(doc, str) else json.dumps(doc, indent=2), end="" if isinstance(doc, str) else "\n")
    except InstallError as e:
        print(f"cardcheck: {e}", file=sys.stderr)
        return 1
    for secret in p.secrets:
        what = f" ({secret.description})" if secret.description else ""
        how = "VS Code prompts for it on first start" if args.client == "vscode" else f"export {secret.env}=..."
        print(f"# secret {secret.var}{what}: {how}", file=sys.stderr)
    if p.skipped:
        print(f"# skipped optional header(s): {', '.join(p.skipped)} (add --include-optional)", file=sys.stderr)
    for n in p.notes:
        print(f"# {n}", file=sys.stderr)
    return 0


def _dev_server(args: argparse.Namespace) -> int:
    srv = DevServer(args.host, args.port, frozenset(args.breaks))
    base = srv.base
    print(f"cardcheck dev-server on {base}", flush=True)
    print(f"  catalog: {base}/.well-known/ai-catalog.json", flush=True)
    print(f"  card:    {base}/mcp/server-card", flush=True)
    print(f"  mcp:     {base}/mcp", flush=True)
    if args.breaks:
        print(f"  broken:  {', '.join(args.breaks)}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
