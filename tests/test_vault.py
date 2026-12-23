import os
import sys

import pytest
from cryptography.fernet import Fernet

from mcp_vault.vault import Vault, VaultError, load_or_create_key


def test_roundtrip(env):
    v = Vault()
    v.set("k1", "one")
    v.set("k2", "two")
    assert v.get("k1") == "one"
    assert v.names() == ["k1", "k2"]
    assert v.has("k1") and not v.has("nope")
    assert v.delete("k1") is True
    assert v.delete("k1") is False
    assert v.get("k1") is None


def test_values_and_names_are_encrypted_on_disk(env):
    Vault().set("planted_name", "planted-value-123")
    raw = (env / "secrets.vault").read_bytes()
    assert b"planted-value-123" not in raw
    assert b"planted_name" not in raw


def test_wrong_key_fails_cleanly(env, monkeypatch):
    Vault().set("k", "v")
    monkeypatch.setenv("MCP_VAULT_KEY", Fernet.generate_key().decode())
    with pytest.raises(VaultError):
        Vault().get("k")


def test_empty_secret_refused(env):
    with pytest.raises(VaultError):
        Vault().set("k", "")


def test_atomic_write_leaves_no_temp_file(env):
    v = Vault()
    for i in range(5):
        v.set(f"k{i}", "x")
    assert sorted(p.name for p in env.iterdir()) == ["secrets.vault", "servers.yaml"]


def test_key_file_generated_once(env, monkeypatch):
    monkeypatch.delenv("MCP_VAULT_KEY")
    first = load_or_create_key()
    assert load_or_create_key() == first
    assert (env / "master.key").read_bytes().strip() == first


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_key_and_vault_are_owner_only(env, monkeypatch):
    monkeypatch.delenv("MCP_VAULT_KEY")
    Vault().set("k", "v")
    for name in ("master.key", "secrets.vault"):
        assert os.stat(env / name).st_mode & 0o077 == 0
