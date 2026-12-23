"""Audit trace of tool calls: append-only JSONL, redacted before it touches the disk.

Each record: {ts, server, event, method, id, status, detail}.
Path: MCP_VAULT_TRACE (default ~/.mcp-vault/trace.jsonl).
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any, Iterable

from .redact import redact_obj
from .vault import home


def trace_path() -> Path:
    return Path(os.environ.get("MCP_VAULT_TRACE", home() / "trace.jsonl"))


class Tracer:
    def __init__(self, server: str, known_secrets: Iterable[str] = (),
                 path: Path | None = None) -> None:
        self.server = server
        self.known = tuple(known_secrets)
        self.path = path or trace_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: str, *, method: str = "", id: Any = None,
             status: str = "", detail: Any = None) -> None:
        rec = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "server": self.server,
            "event": event,  # launch | call | response | exit
            "method": method,
            "id": id,
            "status": status,
            "detail": redact_obj(detail, self.known) if detail is not None else None,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def jsonrpc(self, line: str, direction: str) -> None:
        """Record one JSON-RPC line. direction: 'in' (client -> server) or 'out'."""
        try:
            msg = json.loads(line)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        if direction == "in" and msg.get("method"):
            self.emit("call", method=msg["method"], id=msg.get("id"),
                      detail={"params": msg.get("params")})
        elif direction == "out" and "id" in msg and "method" not in msg:
            failed = "error" in msg
            self.emit("response", id=msg.get("id"), status="error" if failed else "ok",
                      detail=msg.get("error") if failed else None)
