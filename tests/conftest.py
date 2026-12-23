import pytest
from cryptography.fernet import Fernet


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "vault-home"
    home.mkdir()
    monkeypatch.setenv("MCP_VAULT_HOME", str(home))
    monkeypatch.setenv("MCP_VAULT_KEY", Fernet.generate_key().decode())
    for var in ("MCP_VAULT_FILE", "MCP_VAULT_KEYFILE", "MCP_VAULT_TRACE"):
        monkeypatch.delenv(var, raising=False)
    manifest = home / "servers.yaml"
    manifest.write_text(
        "servers:\n"
        "  - name: demo\n"
        "    command: echo\n"
        "    args: [hello]\n"
        "    description: test server\n"
        "    env: {DEMO_SETTING: '1'}\n"
        "    secrets: {DEMO_KEY: demo_key}\n",
        encoding="utf-8")
    monkeypatch.setenv("MCP_VAULT_SERVERS", str(manifest))
    return home
