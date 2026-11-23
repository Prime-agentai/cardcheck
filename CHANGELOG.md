# Changelog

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
