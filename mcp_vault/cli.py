"""mcp-vault command line.

  mcp-vault set <name>          # the value is read from a hidden prompt or stdin, never argv
  mcp-vault list                # names only
  mcp-vault reveal <name>
  mcp-vault delete <name>
  mcp-vault servers             # servers in the manifest and the secrets each needs
  mcp-vault show <server>       # launch spec with secrets masked
  mcp-vault config [--out F]    # mcpServers block for your MCP client (no secrets inside)
  mcp-vault launch <server>     # what the MCP client runs
  mcp-vault trace [-n 20]
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import broker, servers
from .trace import trace_path
from .vault import Vault, VaultError


def cmd_set(a) -> int:
    if sys.stdin.isatty():
        value = getpass.getpass(f"Value for '{a.name}' (hidden): ")
    else:
        value = sys.stdin.readline().rstrip("\r\n")
    Vault().set(a.name, value)
    print(f"Stored '{a.name}'.")
    return 0


def cmd_list(_a) -> int:
    print("\n".join(Vault().names()) or "(empty vault)")
    return 0


def cmd_reveal(a) -> int:
    value = Vault().get(a.name)
    if value is None:
        print(f"No secret named '{a.name}'.", file=sys.stderr)
        return 1
    print(value)
    return 0


def cmd_delete(a) -> int:
    print("Deleted." if Vault().delete(a.name) else f"No secret named '{a.name}'.")
    return 0


def cmd_servers(_a) -> int:
    for name, s in servers.load().items():
        print(f"- {name}: secrets={s.required_secrets() or '-'}  {s.description}")
    return 0


def cmd_show(a) -> int:
    print(json.dumps(broker.describe(a.server), ensure_ascii=False, indent=2))
    return 0


def cmd_config(a) -> int:
    text = json.dumps(broker.mcp_config(), indent=2)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"Written to {a.out}")
    else:
        print(text)
    return 0


def cmd_launch(a) -> int:
    return broker.launch(a.server)


def cmd_trace(a) -> int:
    p = trace_path()
    if p.exists():
        for line in p.read_text("utf-8").splitlines()[-a.n:]:
            print(line)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mcp-vault")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("set", "reveal", "delete"):
        sub.add_parser(name).add_argument("name")
    sub.add_parser("list")
    sub.add_parser("servers")
    sub.add_parser("show").add_argument("server")
    sub.add_parser("config").add_argument("--out")
    sub.add_parser("launch").add_argument("server")
    sub.add_parser("trace").add_argument("-n", type=int, default=20)
    a = ap.parse_args(argv)
    try:
        return globals()["cmd_" + a.cmd](a)
    except (VaultError, servers.ManifestError) as ex:
        print(f"mcp-vault: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
