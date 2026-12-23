# mcp-vault

**Start MCP servers with secrets from an encrypted vault, and trace every tool call, so agents never see a raw credential.**

An MCP client config usually looks like this:

```json
{ "mcpServers": { "search": { "command": "my-search", "env": { "SEARCH_API_KEY": "the actual key" } } } }
```

The key sits in plain text in a file that agents can read, that gets shared, and that sometimes ends up in git. Every agent, and every subagent it spawns, can read it.

`mcp-vault` puts a small broker in between:

```
 MCP client ──JSON-RPC (stdio)──▶ mcp-vault launch search ──▶ real MCP server
 (Claude Code, Codex…)                     │                    (gets SEARCH_API_KEY
 config has no secrets                     │                     in its environment)
                                           │
              decrypts search_key from the vault, injects it into the child only,
              forwards every message unchanged, and appends each call and response
              to trace.jsonl, redacted
```

The client's config becomes:

```json
{ "mcpServers": { "search": { "command": "mcp-vault", "args": ["launch", "search"] } } }
```

That file holds no secrets, so it can be shared or committed.

## Quick start

```bash
pip install git+https://github.com/galveja/mcp-vault
mcp-vault set search_key                 # hidden prompt; never on the command line
```

`~/.mcp-vault/servers.yaml`:

```yaml
servers:
  - name: search
    command: my-search
    env:     {LOG_LEVEL: info}            # plain settings
    secrets: {SEARCH_API_KEY: search_key} # variable -> name in the vault
    trace: true
```

```bash
mcp-vault show search      # launch spec, secrets shown as <vault:search_key>
mcp-vault config           # the mcpServers block to paste into your client
mcp-vault trace -n 20      # last calls
```

## Design decisions

- **Secrets by name, never by value.** The manifest says `SEARCH_API_KEY: search_key`; the value lives only in the vault. `mcp-vault set` reads it from a hidden prompt or stdin, never from argv, where it would land in shell history and process lists.
- **Encrypted at rest, names included.** The vault is one Fernet blob (AES-128-CBC + HMAC-SHA256). Without the master key you cannot even list what is stored.
- **Crash-safe, private writes.** Vault and key are written to a temp file created with mode `0600` from the first byte, then swapped in with `os.replace`. A crash leaves the old vault or the new one, never half of one, and there is no instant where another user can read the key.
- **Two layers of redaction in the trace.** Pattern matching catches well-known formats (`sk-…`, `ghp_…`, `Bearer …`, `api_key=…`). It misses a key with no recognisable shape, so the broker also redacts the **exact values it injected**. That catches a server that echoes its own key in an error message, which the tests simulate.
- **Tracing never breaks the conversation.** Messages are forwarded byte for byte; a line that is not JSON is passed through and simply not traced.

## Tests

```bash
pip install -e ".[dev]" && pytest
```

The integration test starts a fake MCP server through the broker. It checks that the server receives the secret and that its answers come back unchanged. The fake server then leaks the secret in an error message, and the test checks that the trace still never contains it.

## Limits

- **The child inherits the client's environment** (PATH and everything else) plus its own secrets. Any secret already in the client's environment reaches the server too.
- **On Windows, file modes are ignored.** Protection comes from the user profile's ACL. The master key is as safe as the account that owns it. For stronger isolation, keep the key in `MCP_VAULT_KEY`, set by something you trust, rather than on disk.
- **A broker is not a sandbox.** Once a server has a key, it can use it however it likes. The trace tells you what was asked; it does not stop it.
- Only stdio servers. HTTP-transport MCP servers are out of scope.

## Origin

This is the credentials layer of a personal agent system I built, where subagents call tools but must never hold tokens. I extracted it and hardened it for general use: hidden-prompt input only, atomic private writes, and redaction of the injected values.

MIT License.
