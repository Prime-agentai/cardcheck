# Changelog

## 0.1.2 (2026-12-09)

- `lint --ignore CODE` now refuses a code that no finding carries (one line, exit 2, with a
  "did you mean" suggestion). A misspelt code (`unknwon-field`) used to be accepted silently and the
  finding it was meant to drop stayed in the report, or, worse, a typo in a CI config looked like a
  working suppression. `tests/test_codes.py` keeps the list of codes equal to the codes used in the
  source, so adding a check without registering its code fails the suite.

## 0.1.1 (2026-12-02)

Awkward arguments are now refused in one line before anything is sent, instead of crashing or being
reported as a problem with the server being linted.

- `--timeout` must be a finite number of seconds above 0 and at most 3600. `inf` and `1e999` crashed
  with an `OverflowError` traceback; `0`, `-5` and `nan` produced an `unreachable` finding that
  blamed the server ("Operation now in progress", "Timeout value out of range").
- `--header` names must be valid HTTP header names and values may not hold control characters. A
  malformed header used to make every `--live` connection fail, and the report said
  `live-unreachable` or `live-version` about the server.
- `dev-server --port` outside 0-65535 crashed with a traceback in `bind()`.
- A mistyped local file (`./card.json`, `server-card.json`, anything ending in `.json` or starting
  with `./`, `../` or `/`) was looked up as a domain and reported as a DNS failure. It now says
  `cannot read <path>`.
- An empty target is an argument error rather than a lookup of `https:///`.

## 0.1.0 (2026-11-23)

First release.

- `cardcheck lint` for domains (AI Catalog discovery), MCP endpoints (`<url>/server-card`), card
  URLs and local files. It runs the vendored v1 JSON Schema with a stdlib validator, the HTTP rules
  (HTTPS, media type, CORS including the `If-None-Match` preflight, Cache-Control, ETag and 304),
  and the document rules (secrets, templates, private endpoints, protocol versions, same-origin
  `extensionsInfo`, unknown fields, version ranges).
- `--live` drift check: `server/discover` for 2026-07-28, `initialize` for each claimed legacy
  version, and `serverInfo` compared with the card.
- `--json`, `--strict` and `--ignore CODE`, with exit codes 0/1/2.
- `cardcheck discover` lists the servers a domain or URL advertises.
- `cardcheck add` writes config for Claude Code (`.mcp.json`), Cursor and VS Code, and prints a
  TOML snippet for Codex. Secrets become env or input references. Merges never overwrite your
  other servers.
- `cardcheck dev-server` is a conformant fixture with 14 `--break` knobs.
- A composite GitHub Action (`action.yml`).
- `scripts/census.py` runs the registry census. Aggregates for 2026-11-23 are in `docs/`.
