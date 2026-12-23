"""The broker: start an MCP server with its secrets injected, and trace every call.

"Agents never touch raw credentials":
  - the MCP client (Claude Code, Codex, any agent) starts `mcp-vault launch <name>`;
    its config holds no secrets, not even in argv;
  - the broker decrypts the server's secrets from the vault and puts them only in the
    child process's environment;
  - the client speaks JSON-RPC to the broker, which forwards it unchanged to the child
    and records each call and response in the trace, redacted.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Optional

from . import servers as _servers
from .trace import Tracer
from .vault import Vault


@dataclass
class LaunchSpec:
    command: str
    args: list[str]
    cwd: str
    environ: dict[str, str]
    injected: list[str]  # secret values, kept only to redact them from the trace
    missing: list[str]


def resolve(name: str, vault: Optional[Vault] = None, manifest=None) -> LaunchSpec:
    s = _servers.get(name, manifest)
    vault = vault or Vault()
    environ = dict(os.environ)  # inherits PATH and the rest of the client's environment
    environ.update(s.env)
    injected, missing = [], []
    for var, logical in s.secrets.items():
        value = vault.get(logical)
        if value is None:
            missing.append(logical)
        else:
            environ[var] = value
            injected.append(value)
    return LaunchSpec(s.command, list(s.args), s.cwd, environ, injected, missing)


def describe(name: str, vault: Optional[Vault] = None, manifest=None) -> dict:
    """A safe view of a launch: secrets appear as <vault:name> or <MISSING:name>."""
    s = _servers.get(name, manifest)
    vault = vault or Vault()
    shown = dict(s.env)
    for var, logical in s.secrets.items():
        shown[var] = f"<vault:{logical}>" if vault.has(logical) else f"<MISSING:{logical}>"
    return {"name": s.name, "command": s.command, "args": s.args, "cwd": s.cwd,
            "env": shown, "required_secrets": s.required_secrets(), "trace": s.trace}


def mcp_config(manifest=None) -> dict:
    """The `mcpServers` block for an MCP client: every server starts through the broker,
    so the file can be shared or committed."""
    return {"mcpServers": {name: {"command": "mcp-vault", "args": ["launch", name]}
                           for name in _servers.load(manifest)}}


def _pump(src, dst, on_line, close_dst: bool) -> None:
    for raw in iter(src.readline, b""):
        try:
            on_line(raw.decode("utf-8", "replace"))
        except Exception:
            pass  # tracing must never break the conversation
        try:
            dst.write(raw)
            dst.flush()
        except (BrokenPipeError, ValueError, OSError):
            break
    if close_dst:  # client closed stdin: tell the server
        try:
            dst.close()
        except OSError:
            pass


def launch(name: str, vault: Optional[Vault] = None, manifest=None) -> int:
    """Start the server with its secrets and trace its stdio. Returns its exit code."""
    s = _servers.get(name, manifest)
    spec = resolve(name, vault, manifest)
    tracer = Tracer(name, known_secrets=spec.injected) if s.trace else None
    if tracer:
        tracer.emit("launch", status="missing_secrets" if spec.missing else "ok",
                    detail={"command": spec.command, "args": spec.args,
                            "missing_secrets": spec.missing})
    if spec.missing:
        sys.stderr.write(f"[mcp-vault] '{name}' is missing secrets in the vault: "
                         f"{spec.missing}. Starting it anyway.\n")

    proc = subprocess.Popen([spec.command, *spec.args], cwd=spec.cwd or None,
                            env=spec.environ, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, bufsize=0)
    spec.environ.clear()  # drop our plain-text copy as soon as the child has its own

    def nothing(_line):
        return None

    t_in = threading.Thread(target=_pump, daemon=True, args=(
        sys.stdin.buffer, proc.stdin,
        (lambda line: tracer.jsonrpc(line, "in")) if tracer else nothing, True))
    t_out = threading.Thread(target=_pump, daemon=True, args=(
        proc.stdout, sys.stdout.buffer,
        (lambda line: tracer.jsonrpc(line, "out")) if tracer else nothing, False))
    t_in.start()
    t_out.start()
    code = proc.wait()
    t_out.join(timeout=2)
    if tracer:
        tracer.emit("exit", status=str(code))
    return code
