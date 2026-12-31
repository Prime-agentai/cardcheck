# Changelog

## 0.1.4 (2026-12-31)

`add --write` no longer damages the config file it edits.

- It replaced `.mcp.json` through a fresh temp file, so a private `0600` file came back `0664`, a
  symlinked config (dotfiles repo) was replaced by a regular file and the real file went stale,
  and non-ASCII text was rewritten as `\u00e9` escapes. Now the mode is kept, the link is followed,
  and text stays text. A new file gets the normal umask mode.
- A server that was already present and identical (`unchanged`) still rewrote the whole file in
  cardcheck's 2-space style. Now the file is left alone, mtime and indent included.
- A config that was not UTF-8, or a directory you cannot write to, ended in a Python traceback.
  Now one line (`cannot read ... as UTF-8 text`, `cannot write ...: Permission denied`), exit 1;
  the temp file is removed on any failure.
- README sample output refreshed to the URNs huggingface.co serves today.
- `tests/test_merge_safety.py`: 6 tests, all fail on 0.1.3 (checked by stashing the fix).

## 0.1.3 (2026-12-20)

`--live` no longer blames the card when the server did not answer.

- A server that answered `initialize` with 500, 503, 429, an HTML page, a 404 or a redirect was
  reported as `live-version: card claims 2025-11-25 but the server answered initialize with HTTP 503`
  with the fix "remove versions the server does not accept". That blamed the card for an outage or
  for a wrong url. Now `live-unavailable` (5xx, 429, no response: says nothing about the card) or
  `live-not-mcp` (404, HTML, a redirect: the card's remote `url` is probably wrong), each naming the
  status. Only a JSON-RPC answer (a different `protocolVersion`, or an error) counts as a refusal.
  When one claimed version answers and another gets no answer, the second is an info note, not a warning.
- A POST redirect used to be turned into a GET by urllib, so the card (or any page) could be read as an
  MCP answer. Same-origin 307/308 are now followed with the method and body; any other redirect is
  reported with its `Location`. A `--header` credential is never sent to another origin.
- The session-closing `DELETE` follows no redirects either.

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
