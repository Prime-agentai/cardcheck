"""Render a Server Card as client configuration.

Secrets never get written: every input marked ``isSecret`` becomes a reference the client resolves
at runtime (an environment variable, or a VS Code password prompt). Non-secret inputs take
``--var`` values, then the card's ``default``.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .checks import TEMPLATE

CLIENTS = ("claude", "cursor", "vscode", "codex")
PROJECT_FILES = {"claude": ".mcp.json", "cursor": ".cursor/mcp.json", "vscode": ".vscode/mcp.json"}


_GENERIC_LABELS = frozenset({"com", "io", "co", "ai", "dev", "org", "net", "app", "www", "mcp", "github", "so", "sh"})


class InstallError(Exception):
    pass


@dataclass
class Secret:
    var: str  # variable name inside the card
    env: str  # environment variable the user exports
    description: str


@dataclass
class Plan:
    name: str
    url: str  # may contain placeholders such as ${env:X} only for secrets; url vars are resolved
    headers: dict[str, list[str | Secret]] = field(default_factory=dict)  # literal parts and secrets
    secrets: list[Secret] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # optional headers left out
    notes: list[str] = field(default_factory=list)


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def slug(card: dict[str, Any]) -> str:
    base = card.get("title") if isinstance(card.get("title"), str) else None
    if not base:
        name = str(card.get("name", "server"))
        ns, _, tail = name.partition("/")
        if tail and tail not in ("mcp", "server", "mcp-server"):
            base = tail
        else:
            labels = [x for x in ns.split(".") if x and x not in _GENERIC_LABELS]
            base = max(labels, key=len) if labels else ns
    s = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")
    return s or "server"


def _env_name(server: str, var: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", f"{server}_{var}".upper()).strip("_")


def plan(card: dict[str, Any], *, remote_index: int | None = None, name: str | None = None,
         values: dict[str, str] | None = None, include_optional: bool = False) -> Plan:
    values = values or {}
    remotes = [r for r in card.get("remotes") or [] if isinstance(r, dict)]
    if not remotes:
        raise InstallError("the card has no remotes, so there is nothing to connect to")
    if remote_index is None:
        pick = next((r for r in remotes if r.get("type") == "streamable-http"), remotes[0])
    elif 0 <= remote_index < len(remotes):
        pick = remotes[remote_index]
    else:
        raise InstallError(f"--remote {remote_index} is out of range (card has {len(remotes)})")
    if pick.get("type") != "streamable-http":
        raise InstallError(f"remote type {pick.get('type')!r} is not supported; only streamable-http")
    server = name or slug(card)
    p = Plan(server, "")

    url = str(pick.get("url", ""))
    raw = pick.get("variables")
    uvars: dict[str, Any] = raw if isinstance(raw, dict) else {}
    resolved: dict[str, str] = {}
    for var in TEMPLATE.findall(url):
        spec = _obj(uvars.get(var))
        if spec.get("isSecret"):
            raise InstallError(f"url variable {var!r} is secret; a secret in a URL ends up in logs, refusing")
        val = values.get(var, spec.get("default"))
        if not isinstance(val, str):
            desc = f" ({spec['description']})" if isinstance(spec.get("description"), str) else ""
            raise InstallError(f"url needs {{{var}}}{desc}: pass --var {var}=VALUE")
        if isinstance(spec.get("choices"), list) and spec["choices"] and val not in spec["choices"]:
            raise InstallError(f"--var {var}={val!r} is not one of {spec['choices']}")
        resolved[var] = val
    p.url = TEMPLATE.sub(lambda m: resolved[m.group(1)], url)

    for header in pick.get("headers") or []:
        if not isinstance(header, dict) or not isinstance(header.get("name"), str):
            continue
        hname = header["name"]
        required = bool(header.get("isRequired"))
        raw_h = header.get("variables")
        hvars: dict[str, Any] = raw_h if isinstance(raw_h, dict) else {}
        value = header.get("value")
        if not isinstance(value, str):
            # The whole header value is the input.
            value = "{__value__}"
            hvars = {"__value__": header}
        if not required and not include_optional:
            p.skipped.append(hname)
            continue
        parts: list[str | Secret] = []
        pos = 0
        for m in TEMPLATE.finditer(value):
            parts.append(value[pos:m.start()])
            var = m.group(1)
            spec = _obj(hvars.get(var))
            label = hname if var == "__value__" else var
            if spec.get("isSecret") or (var == "__value__" and header.get("isSecret")):
                sec = Secret(label, _env_name(server, label), str(spec.get("description") or header.get("description") or ""))
                if sec.env not in {s.env for s in p.secrets}:
                    p.secrets.append(sec)
                if label in values:
                    p.notes.append(f"ignored --var {label}: it is secret, export {sec.env} instead")
                parts.append(sec)
            else:
                val = values.get(label, spec.get("default"))
                if not isinstance(val, str):
                    raise InstallError(f"header {hname} needs {{{label}}}: pass --var {label}=VALUE")
                parts.append(val)
            pos = m.end()
        parts.append(value[pos:])
        p.headers[hname] = [x for x in parts if x != ""]
    return p


def _join(parts: list[str | Secret], ref: str) -> str:
    return "".join(x if isinstance(x, str) else ref.format(env=x.env, id=x.env.lower()) for x in parts)


def render(p: Plan, client: str) -> tuple[dict[str, Any] | str, str | None]:
    """Return (config, project file it belongs in, or None for print-only)."""
    if client == "claude":
        entry: dict[str, Any] = {"type": "http", "url": p.url}
        if p.headers:
            entry["headers"] = {k: _join(v, "${{{env}}}") for k, v in p.headers.items()}
        return {"mcpServers": {p.name: entry}}, PROJECT_FILES["claude"]
    if client == "cursor":
        entry = {"url": p.url}
        if p.headers:
            entry["headers"] = {k: _join(v, "${{env:{env}}}") for k, v in p.headers.items()}
        return {"mcpServers": {p.name: entry}}, PROJECT_FILES["cursor"]
    if client == "vscode":
        entry = {"type": "http", "url": p.url}
        if p.headers:
            entry["headers"] = {k: _join(v, "${{input:{id}}}") for k, v in p.headers.items()}
        inputs = [{"type": "promptString", "id": s.env.lower(), "description": s.description or s.var,
                   "password": True} for s in p.secrets]
        doc: dict[str, Any] = {"servers": {p.name: entry}}
        if inputs:
            doc["inputs"] = inputs
        return doc, PROJECT_FILES["vscode"]
    if client == "codex":
        return _codex_toml(p), None
    raise InstallError(f"unknown client {client!r}; choose from {', '.join(CLIENTS)}")


def _toml_str(s: str) -> str:
    return json.dumps(s)  # a JSON string is a valid TOML basic string


def _codex_toml(p: Plan) -> str:
    table = p.name if re.fullmatch(r"[A-Za-z0-9_-]+", p.name) else _toml_str(p.name)
    lines = [f"[mcp_servers.{table}]", f"url = {_toml_str(p.url)}"]
    static: dict[str, str] = {}
    env_headers: dict[str, str] = {}
    bearer: str | None = None
    for hname, parts in p.headers.items():
        secrets = [x for x in parts if isinstance(x, Secret)]
        literal = [x for x in parts if isinstance(x, str)]
        if not secrets:
            static[hname] = "".join(literal)
        elif hname.lower() == "authorization" and len(secrets) == 1 and "".join(literal).strip().lower() == "bearer":
            bearer = secrets[0].env
        elif len(secrets) == 1 and not "".join(literal).strip():
            env_headers[hname] = secrets[0].env
        else:
            raise InstallError(f"header {hname} mixes text and secrets in a way Codex config cannot express")
    if bearer:
        lines.append(f"bearer_token_env_var = {_toml_str(bearer)}")
    if static:
        lines.append("http_headers = { " + ", ".join(f"{_toml_str(k)} = {_toml_str(v)}" for k, v in static.items()) + " }")
    if env_headers:
        lines.append("env_http_headers = { " + ", ".join(f"{_toml_str(k)} = {_toml_str(v)}" for k, v in env_headers.items()) + " }")
    return "\n".join(lines) + "\n"


def merge_into(path: Path, doc: dict[str, Any], *, force: bool = False) -> str:
    """Merge one server into a project JSON config. Returns "added" or "replaced"."""
    existing: dict[str, Any] = {}
    path = path.resolve()  # a symlinked config stays a symlink: write the real file, not a copy over the link
    if path.exists():
        try:
            loaded = json.loads(path.read_text("utf-8") or "{}")
        except json.JSONDecodeError as e:
            raise InstallError(f"{path} is not valid JSON ({e.msg}); fix it first, cardcheck will not overwrite it") from e
        except (UnicodeDecodeError, OSError) as e:
            raise InstallError(f"cannot read {path} as UTF-8 text ({e.__class__.__name__}); cardcheck will not overwrite it") from e
        if not isinstance(loaded, dict):
            raise InstallError(f"{path} does not hold a JSON object")
        existing = loaded
    key = "servers" if "servers" in doc else "mcpServers"
    (name, entry), = doc[key].items()
    servers = existing.setdefault(key, {})
    if not isinstance(servers, dict):
        raise InstallError(f"{path}: {key!r} is not an object")
    outcome = "added"
    if name in servers:
        if not force and servers[name] != entry:
            raise InstallError(f"{path} already has a server named {name!r}; use --name or --force")
        outcome = "replaced" if servers[name] != entry else "unchanged"
    servers[name] = entry
    new_inputs = 0
    if "inputs" in doc:
        inputs = existing.setdefault("inputs", [])
        have = {i.get("id") for i in inputs if isinstance(i, dict)}
        fresh = [i for i in doc["inputs"] if i["id"] not in have]
        inputs.extend(fresh)
        new_inputs = len(fresh)
    if outcome == "unchanged" and not new_inputs and path.exists():
        return outcome  # nothing to say: leave the user's file, its indent and its mtime alone
    _write_replacing(path, json.dumps(existing, indent=2, ensure_ascii=False) + "\n")
    return outcome


def _write_replacing(path: Path, text: str) -> None:
    """Replace ``path`` atomically, keeping its mode; a private (0600) config must not become 0664."""
    try:
        mode = path.stat().st_mode & 0o7777 if path.exists() else None
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if mode is not None else 0o666)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            if mode is not None:
                os.chmod(tmp, mode)
            tmp.replace(path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError as e:
        raise InstallError(f"cannot write {path}: {e.strerror or e}") from e
