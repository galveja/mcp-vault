import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_vault import broker
from mcp_vault.servers import ManifestError, load
from mcp_vault.vault import Vault

ROOT = Path(__file__).resolve().parents[1]

# A fake MCP server: answers each request, reports whether it got the secret, and on
# "leak" puts the secret inside an error message (a server that misbehaves).
CHILD = """\
import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    secret = os.environ.get("CHILD_KEY")
    if req["method"] == "leak":
        resp = {"jsonrpc": "2.0", "id": req["id"],
                "error": {"code": -1, "message": "auth failed for " + str(secret)}}
    else:
        resp = {"jsonrpc": "2.0", "id": req["id"],
                "result": {"saw_secret": secret == "plain7Qx9vLm2ZrT"}}
    print(json.dumps(resp), flush=True)
"""


def test_manifest(env):
    s = load()["demo"]
    assert s.required_secrets() == ["demo_key"]
    assert s.env == {"DEMO_SETTING": "1"}


def test_manifest_rejects_duplicates(env, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("servers:\n  - {name: a, command: x}\n  - {name: a, command: y}\n")
    with pytest.raises(ManifestError):
        load(bad)


def test_resolve_injects(env):
    Vault().set("demo_key", "value-123")
    spec = broker.resolve("demo")
    assert spec.environ["DEMO_KEY"] == "value-123"
    assert spec.environ["DEMO_SETTING"] == "1"
    assert spec.missing == []


def test_resolve_reports_missing(env):
    spec = broker.resolve("demo")
    assert spec.missing == ["demo_key"]
    assert "DEMO_KEY" not in spec.environ


def test_describe_masks(env):
    Vault().set("demo_key", "must-not-appear-123")
    view = broker.describe("demo")
    assert "must-not-appear-123" not in json.dumps(view)
    assert view["env"]["DEMO_KEY"] == "<vault:demo_key>"


def test_client_config_holds_no_secrets(env):
    Vault().set("demo_key", "must-not-appear-123")
    cfg = broker.mcp_config()
    assert cfg == {"mcpServers": {"demo": {"command": "mcp-vault", "args": ["launch", "demo"]}}}


def test_launch_injects_traces_and_redacts(env, tmp_path, monkeypatch):
    child = tmp_path / "child.py"
    child.write_text(CHILD, encoding="utf-8")
    manifest = tmp_path / "child.yaml"
    manifest.write_text(
        "servers:\n  - name: child\n"
        f"    command: {json.dumps(sys.executable)}\n"
        f"    args: [{json.dumps(str(child))}]\n"
        "    secrets: {CHILD_KEY: child_key}\n", encoding="utf-8")
    monkeypatch.setenv("MCP_VAULT_SERVERS", str(manifest))
    # No known prefix: only the injected-value layer of redaction can catch it.
    Vault().set("child_key", "plain7Qx9vLm2ZrT")

    calls = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": {}}) + "\n"
                    for i, m in ((1, "tools/call"), (2, "leak")))
    out = subprocess.run([sys.executable, "-m", "mcp_vault.cli", "launch", "child"],
                         input=calls.encode(), capture_output=True, timeout=30, cwd=ROOT,
                         env={**os.environ, "PYTHONPATH": str(ROOT)})
    replies = [json.loads(l) for l in out.stdout.decode().splitlines()]
    assert replies[0]["result"]["saw_secret"] is True          # injected
    assert "plain7Qx9vLm2ZrT" in replies[1]["error"]["message"]  # forwarded unchanged

    trace = (env / "trace.jsonl").read_text("utf-8")
    events = [json.loads(l)["event"] for l in trace.splitlines()]
    # Calls and responses are traced by two threads, so they may interleave.
    assert events[0] == "launch" and events[-1] == "exit"
    assert sorted(events[1:-1]) == ["call", "call", "response", "response"]
    assert "plain7Qx9vLm2ZrT" not in trace                      # but never logged
    assert "REDACTED" in trace


def test_set_never_takes_the_value_from_argv(env):
    out = subprocess.run([sys.executable, "-m", "mcp_vault.cli", "set", "k", "--value", "x"],
                         capture_output=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert out.returncode != 0
    out = subprocess.run([sys.executable, "-m", "mcp_vault.cli", "set", "k"], input=b"from-stdin\n",
                         capture_output=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert out.returncode == 0
    assert Vault().get("k") == "from-stdin"
