# cardcheck

**Lint the MCP Server Card you publish, and install the ones others publish.** cardcheck checks
[SEP-2127](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/seps/2127-mcp-server-cards.md)
Server Cards and AI Catalogs against the schema *and* the normative discovery rules (CORS, caching,
media types, secrets, same-origin trust). It then connects to the running server to catch drift.
It turns any card into config for Claude Code, Cursor, VS Code or Codex. No dependencies.

```console
$ uvx --from git+https://github.com/Prime-agentai/cardcheck cardcheck lint huggingface.co --live

catalog https://huggingface.co/.well-known/ai-catalog.json
  i cors: Access-Control-Allow-Origin is https://huggingface.co, so browser-based clients on other origins cannot read this document
  i catalog-other: 1 non-MCP entry: application/ai-registry+json (urn:air:huggingface.co:registry:discover)
  ✓ 4 check(s) passed (-v to list)

card https://huggingface.co/mcp/server-card (urn:air:huggingface.co:mcp:hub)
  i versions-missing: remote does not list supportedProtocolVersions [/remotes/0]
  i live-version: server speaks 2026-07-28, 2025-11-25; the card could list supportedProtocolVersions [/remotes/0]
  ✓ 13 check(s) passed (-v to list)

PASS: 0 error(s), 0 warning(s), 4 note(s), 17 passed
```

## Why this exists: we linted every card in the MCP Registry

Server Cards are a Final MCP extension, and publishers are already serving them. Nothing in the
official tooling checks them: the MCP conformance suite, the Inspector, and the TypeScript and
Python SDKs contain no server-card code (GitHub code search, 2026-11-23). On 2026-11-23 we ran [`scripts/census.py`](scripts/census.py). It probed
`<url>/server-card` on **all 9,369 public streamable-http remotes** in the official MCP Registry,
without credentials ([raw aggregates](docs/census-2026-11-23.json)):

| What we found | Count |
|---|---:|
| Remotes that answer `/server-card` with JSON | 752 (8%) |
| …that are a v1 Server Card | **565** (about 453 distinct sites) |
| …that are an older draft shape (`serverInfo`/`transport`/`capabilities`…), or the registry's `server.json` | 122 + 20 |
| v1 cards with **zero** errors and warnings | **234 (41%)** |
| v1 cards with at least one **error** | 108 (19%) |
| v1 cards whose **CORS preflight** fails, so a browser revalidating with `If-None-Match` is blocked | 257 (45%) |
| v1 cards with no `ETag` | 191 (34%) |
| v1 cards served as `application/json` instead of `application/mcp-server-card+json` | 83 (15%) |
| v1 cards that fail the v1 JSON Schema | 83 (15%) |
| v1 cards missing the required `Access-Control-Allow-Origin: *` | 37 (7%) |
| Cards behind auth middleware (card path answers 401/403) | 933 remotes (not all intend to publish a card) |

These numbers come from one run and are not a ranking. Per-server results are not published. Run
the census yourself to get them.

## Quickstart (30 seconds)

```bash
# Lint: a domain (AI Catalog, then every card), an MCP endpoint, a card URL, or a local file
uvx --from git+https://github.com/Prime-agentai/cardcheck cardcheck lint https://mcp.notion.com/mcp
uvx --from git+https://github.com/Prime-agentai/cardcheck cardcheck lint ./server-card.json

# See what a domain advertises
uvx --from git+https://github.com/Prime-agentai/cardcheck cardcheck discover huggingface.co

# Add a server to this project's Claude Code config (.mcp.json); secrets become ${ENV} references
uvx --from git+https://github.com/Prime-agentai/cardcheck cardcheck add https://mcp.context7.com/mcp --client claude --write
```

You need Python 3.11+ and nothing else. cardcheck uses only the standard library. If `uvx` is
not on your PATH, `uv tool run` is the same command. You can also run it from a checkout with
`PYTHONPATH=src python3 -m cardcheck`.

## How it works

```mermaid
flowchart LR
    T[target] -->|domain| C["/.well-known/ai-catalog.json"]
    T -->|MCP URL| K["&lt;url&gt;/server-card"]
    T -->|file| D[document rules]
    C -->|entry.url| K
    C -->|entry.data| D
    K --> H["HTTP rules<br/>status · HTTPS · media type<br/>CORS + preflight · Cache-Control<br/>ETag → 304"]
    H --> D["document rules<br/>v1 JSON Schema · unknown fields<br/>secrets · templates · private hosts<br/>versions · same-origin extensionsInfo"]
    D -->|--live| L["drift<br/>server/discover (2026-07-28)<br/>initialize per claimed version<br/>serverInfo vs card"]
    D --> R[report: text / --json / exit code]
    L --> R
    D -->|add| A[".mcp.json · .cursor/mcp.json<br/>.vscode/mcp.json · codex TOML"]
```

cardcheck follows the client discovery flow from the spec's `docs/discovery.md`:

1. Fetch the catalog.
2. Select the `application/mcp-server-card+json` entries.
3. Fetch each card with the card media type in `Accept`.
4. Check every rule along the way.

## What it checks

Every finding has a stable code, which you can pass to `--ignore` or match in `--json` output.
`error` means the spec says MUST, or clients will break. `warn` means a SHOULD, or something
clients cannot use. `info` is a note.

| Code | Level | Rule |
|---|---|---|
| `schema` | error | Validates against the upstream v1 `server-card.schema.json`, with JSON-Pointer paths. The schema is vendored, and the validator refuses keywords it does not implement |
| `auth-required` / `not-found` / `unreachable` | error | The card must be fetchable without credentials. It is public metadata |
| `https` | error | The spec says cards MUST be served over HTTPS in production (`localhost` is allowed) |
| `cors-origin` | error | The spec requires `Access-Control-Allow-Origin: *` (MUST) |
| `cors-preflight` | warn | `OPTIONS` must allow `GET` with `If-None-Match`, or browser revalidation fails |
| `cors-expose` | warn | `ETag` must be in `Access-Control-Expose-Headers` |
| `cache-control` / `etag` / `conditional-get` | warn | The SHOULD rules: `public, max-age`, an `ETag`, and `304` on `If-None-Match` |
| `media-type` | warn | `application/mcp-server-card+json` (card) or `application/ai-catalog+json` (catalog) |
| `leaked-secret` | error | Token-shaped strings anywhere in the card (GitHub, Slack, AWS, Google, JWT, provider keys, literal bearer tokens) |
| `secret-literal` / `secret-default` | error | An input marked `isSecret` that has a fixed `value` or a `default`, which publishes it |
| `template-undeclared` / `template-unused` | error / warn | Every `{var}` in a URL or header value must be declared, and every declared variable should be used |
| `private-endpoint` | error | The spec says remotes MUST NOT expose internal topology (RFC 1918, `localhost`, `.internal`, `.corp`…). This is only a note when the card itself is local |
| `extinfo-untrusted` | warn | `extensionsInfo` can only be trusted from a card on the remote's own HTTPS origin. Inline catalog cards and cross-origin redirects void that trust |
| `unknown-field` | warn | Fields outside the v1 schema are usually draft-era leftovers, which clients ignore. Vendor data goes under `_meta` |
| `version-range` | warn | A `version` must be an exact version, not `latest`, `^1.2` or `1.x` |
| `version-unknown` / `version-unpublished` / `versions-missing` | warn / info | `supportedProtocolVersions` must contain real MCP revisions |
| `card-location` | info | Is the card at the reserved `<streamable-http-url>/server-card`, where clients that know only the MCP URL look? |
| `catalog-*` / `air-*` | error / info | Catalog structure, exactly one of `url` or `data` per entry, and `urn:air:` identifiers |
| `live-version` | warn | With `--live`, every claimed version is requested for real: `server/discover` for 2026-07-28, `initialize` for older revisions. A server that downgrades or refuses one has an overstated card |
| `live-unavailable` / `live-not-mcp` | warn | With `--live`, the endpoint never answered as an MCP server. `live-unavailable`: 5xx, 429 or no response, which says nothing about the card, so re-run later. `live-not-mcp`: 404, an HTML page or a redirect that was not a same-origin 307/308, so the card's remote `url` is probably wrong |
| `live-drift` / `live-name` / `live-title` | warn / info | With `--live`, the card's `version`, `name` and `title` are compared with the live `serverInfo` |

`--live` only sends `server/discover` and `initialize`, and it closes any session it opens with
`DELETE`. It never calls tools. Pass `--header 'Authorization: Bearer …'` to check a server that
needs auth. Headers are sent on live connections only, never on card fetches.

## In CI

The repo is also a GitHub Action:

```yaml
- uses: Prime-agentai/cardcheck@v0.1.0
  with:
    target: https://mcp.example.com/mcp   # or ./server-card.json before you deploy
    args: --live --strict
```

The exit code is `0` when there are no errors, or no warnings either with `--strict`. It is `1`
otherwise, and `2` on a usage error. `--json` writes a machine-readable report.

## `add`: from card to client config, without pasting secrets

```console
$ cardcheck add https://mcp.exa.ai/mcp --client codex --include-optional
# secret x-api-key (Exa API key. …): export EXA_X_API_KEY=...
[mcp_servers.exa]
url = "https://mcp.exa.ai/mcp"
env_http_headers = { "x-api-key" = "EXA_X_API_KEY" }
```

| Client | Output | How secrets are referenced |
|---|---|---|
| `claude` | `.mcp.json` (with `--write`) | `${ENV}`. **Verified live:** Claude Code 2.1.330 expanded it and sent the real header to a capture server |
| `cursor` | `.cursor/mcp.json` | `${env:ENV}` |
| `vscode` | `.vscode/mcp.json` | `${input:id}` with a `promptString` `password: true` input |
| `codex` | printed TOML for `~/.codex/config.toml` | `bearer_token_env_var` / `env_http_headers` |

URL variables take values from `--var name=value`, then from the card's `default`, and must be in
`choices` if the card lists them. Secret URL variables are refused, because a secret in a URL ends
up in logs. Optional headers are left out unless you pass `--include-optional`. `--write` merges
into existing files, keeps your other servers, and will not overwrite a different server of the
same name without `--force`.

## A fixture for server authors

```bash
cardcheck dev-server --port 8765                       # a conformant catalog + card + MCP endpoint
cardcheck dev-server --break no-preflight --break drift-version   # break one rule at a time
```

There are 14 knobs: `auth-card`, `no-cors`, `no-expose`, `no-preflight`, `no-cache`, `no-304`,
`wrong-type`, `unknown-field`, `leak-secret`, `bad-schema`, `drift-version`, `overclaim`,
`card-redirect` and `inline-extinfo`. The test suite proves that each knob trips its rule and only
its rule.

## Honest limits

- **Spec version.** The schema is vendored from `modelcontextprotocol/ext-server-card@28db12c`
  (2026-11-19, Apache-2.0, see `NOTICE`). The extension can evolve, so re-vendor when it does.
- **AI Catalog** structure is checked only as far as `docs/discovery.md` describes it. The full
  AI Catalog spec is not validated.
- **`--live`** covers streamable-http only (not the deprecated SSE transport). Templated remotes
  need `--var`, and servers behind OAuth need `--header`. There is no OAuth login.
- **The `name` comparison is a note, not a warning.** Card names are reverse-DNS registry names,
  and most servers report a display name in `serverInfo.name`. In our live checks, Hugging Face
  matched exactly, and Context7 and Exa did not.
- **Secret detection** uses patterns. It catches common token shapes and misses opaque ones. A
  key published on purpose (for example a shared demo key) is still flagged, so silence it with
  `--ignore leaked-secret`.
- **Cursor, VS Code and Codex output** follows their documented config formats. Only the Claude
  Code output was verified against the real client.

## Roadmap

- `cardcheck init`: generate a card from a running server's `server/discover`
- A sanity check of the AI Catalog `host` object, and validation of A2A entries in catalogs
- An OAuth login for `--live` on protected servers
- SARIF output for GitHub code scanning
- A watch mode that alerts when a published card drifts from the deployed server

## Development

```bash
uv run --no-project --with pytest --with mypy bash scripts/check.sh   # mypy --strict, tests, CLI end to end
CARDCHECK_NETWORK=1 bash scripts/check.sh                              # also lint a few public servers
PYTHONPATH=src python3 scripts/census.py --out /tmp/census.json        # the registry census
```

MIT licensed. The vendored schema and the upstream example fixtures are Apache-2.0 (see `NOTICE`).
