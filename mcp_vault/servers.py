"""The manifest: which MCP servers exist, how to start them, and which secrets each one
needs, by logical name, never by value.

    servers:
      - name: search
        command: python
        args: ["-m", "my_search_server"]
        env:     {LOG_LEVEL: info}                 # plain settings
        secrets: {SEARCH_API_KEY: search_key}      # ENV_VAR -> name in the vault
        trace: true

Path: MCP_VAULT_SERVERS (default ~/.mcp-vault/servers.yaml).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .vault import home


class ManifestError(Exception):
    pass


@dataclass
class Server:
    name: str
    command: str
    args: list[str] = field(default_factory=list)
    cwd: str = ""
    description: str = ""
    env: dict[str, str] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)  # ENV_VAR -> logical name
    trace: bool = True

    def required_secrets(self) -> list[str]:
        return sorted(set(self.secrets.values()))


def manifest_path(path: str | os.PathLike | None = None) -> Path:
    if path:
        return Path(path)
    return Path(os.environ.get("MCP_VAULT_SERVERS", home() / "servers.yaml"))


def load(path: str | os.PathLike | None = None) -> dict[str, Server]:
    p = manifest_path(path)
    if not p.exists():
        raise ManifestError(f"No manifest at {p}")
    raw = yaml.safe_load(p.read_text("utf-8")) or {}
    servers: dict[str, Server] = {}
    for e in raw.get("servers") or []:
        if not e.get("name") or not e.get("command"):
            raise ManifestError(f"Every server needs a name and a command: {e}")
        if e["name"] in servers:
            raise ManifestError(f"Repeated server name: {e['name']}")
        servers[e["name"]] = Server(
            name=e["name"], command=e["command"],
            args=[str(a) for a in e.get("args") or []],
            cwd=e.get("cwd", ""), description=e.get("description", ""),
            env={k: str(v) for k, v in (e.get("env") or {}).items()},
            secrets=dict(e.get("secrets") or {}),
            trace=bool(e.get("trace", True)),
        )
    return servers


def get(name: str, path: str | os.PathLike | None = None) -> Server:
    servers = load(path)
    if name not in servers:
        raise ManifestError(f"Unknown server '{name}'. Known: {sorted(servers)}")
    return servers[name]
