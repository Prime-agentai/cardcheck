#!/usr/bin/env bash
# The one gate: strict types, tests, then the real CLI end to end against the dev server.
# Locally:  uv run --no-project --with pytest --with mypy bash scripts/check.sh
# Network:  CARDCHECK_NETWORK=1 also lints a few public servers (informational in CI).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
PY="${PYTHON:-python3}"
"$PY" -m mypy --strict src
"$PY" -m pytest -q -p no:cacheprovider
export PYTHONPATH="$ROOT/src"
WORK="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
on_err() { echo "check.sh: FAILED at line $1"; for f in "$WORK"/*.log "$WORK"/out "$WORK"/err; do [ -s "$f" ] && { echo "--- $f"; tail -n 20 "$f"; }; done; }
trap 'on_err $LINENO' ERR
CC=("$PY" -m cardcheck)
free_port() { "$PY" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_for() { for _ in $(seq 150); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; echo "timed out waiting for '$2' in $1"; cat "$1"; exit 1; }
OUT="$WORK/out"
# run CLI ARGS... in $WORK/p expecting exit code $1; stdout in $OUT, stderr in $WORK/err
expect() {
  local want="$1"; shift
  set +e; (cd "$WORK/p" && "${CC[@]}" "$@") > "$OUT" 2> "$WORK/err"; local rc=$?; set -e
  [ "$rc" = "$want" ] || { echo "cardcheck $*: expected exit $want, got $rc"; cat "$OUT" "$WORK/err"; exit 1; }
}
mkdir "$WORK/p"
"${CC[@]}" --version

start() {  # start a dev server with optional --break knobs; sets BASE
  local port; port="$(free_port)"
  "${CC[@]}" dev-server --port "$port" "$@" > "$WORK/dev-$port.log" 2>&1 &
  PIDS+=($!)
  wait_for "$WORK/dev-$port.log" "cardcheck dev-server on"
  BASE="http://127.0.0.1:$port"
}

start
GOOD="$BASE"
expect 0 lint "$GOOD/mcp" --live --strict
grep -q "^PASS: 0 error(s), 0 warning(s)" "$OUT"
expect 0 lint "$GOOD/.well-known/ai-catalog.json" --json
"$PY" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["summary"]["error"]==0 and len(d["sections"])==2, d["summary"]' "$OUT"
expect 0 discover "$GOOD/.well-known/ai-catalog.json"
grep -q "dev.cardcheck/fixture — cardcheck fixture  v1.4.0" "$OUT"

# add: project files written and merged, secrets never inline
printf '{"mcpServers": {"mine": {"type": "stdio", "command": "true"}}}\n' > "$WORK/p/.mcp.json"
expect 0 add "$GOOD/mcp" --client claude --write --include-optional
grep -q "added 'cardcheck-fixture' in .mcp.json" "$OUT"
grep -q "export CARDCHECK_FIXTURE_TOKEN=" "$WORK/err"
"$PY" -c 'import json,sys; d=json.load(open(sys.argv[1]))["mcpServers"]; assert set(d)=={"mine","cardcheck-fixture"}; assert d["cardcheck-fixture"]["headers"]["Authorization"]=="Bearer ${CARDCHECK_FIXTURE_TOKEN}", d' "$WORK/p/.mcp.json"
expect 0 add "$GOOD/mcp" --client claude --write --include-optional
grep -q "unchanged" "$OUT"
expect 0 add "$GOOD/mcp" --client codex --include-optional
grep -q 'bearer_token_env_var = "CARDCHECK_FIXTURE_TOKEN"' "$OUT"

# broken servers: the CLI exit code and the finding a publisher sees
start --break auth-card --break leak-secret
expect 1 lint "$BASE/mcp"
grep -q "auth-required: Server Card answered HTTP 401" "$OUT"
start --break leak-secret --break drift-version
expect 1 lint "$BASE/mcp" --live
grep -q "leaked-secret" "$OUT"
grep -q "card version '1.4.0' but the live server reports '9.9.9'" "$OUT"
expect 0 lint "$BASE/mcp" --live --ignore leaked-secret,secret-literal
expect 1 lint "$BASE/mcp" --live --ignore leaked-secret,secret-literal --strict

# a file before deploying it
"$PY" -c 'import json; print(json.dumps({"name": "bad"}))' > "$WORK/p/card.json"
expect 1 lint card.json
grep -q "missing required property '\$schema'" "$OUT"
expect 2 lint
echo "check.sh: dev-server end to end OK"

if [ "${CARDCHECK_NETWORK:-0}" = 1 ]; then
  for t in huggingface.co https://mcp.notion.com/mcp https://mcp.context7.com/mcp; do
    expect 0 lint "$t" --live
    echo "  $t: $(tail -n 1 "$OUT")"
  done
  echo "check.sh: public servers OK"
fi
