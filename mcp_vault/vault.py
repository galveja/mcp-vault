"""Encrypted secret store (Fernet: AES-128-CBC + HMAC-SHA256).

Secrets live encrypted in one file. In plain text they exist only in the memory of the
broker process, for the instant it starts a tool. They are never logged or committed.

Master key, in order:
  1. env MCP_VAULT_KEY (urlsafe base64 of 32 bytes);
  2. key file MCP_VAULT_KEYFILE (default ~/.mcp-vault/master.key). If it does not exist
     it is generated, created with owner-only permissions from the first byte.
Vault file: MCP_VAULT_FILE (default ~/.mcp-vault/secrets.vault).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


class VaultError(Exception):
    pass


def home() -> Path:
    return Path(os.environ.get("MCP_VAULT_HOME", Path.home() / ".mcp-vault"))


def _keyfile() -> Path:
    return Path(os.environ.get("MCP_VAULT_KEYFILE", home() / "master.key"))


def _vault_file() -> Path:
    return Path(os.environ.get("MCP_VAULT_FILE", home() / "secrets.vault"))


def _write_private(path: Path, data: bytes) -> None:
    """Write atomically with mode 0600 set at creation (no window where the file is
    readable by others). On Windows the mode is ignored and the user profile's ACL applies."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)  # a crash leaves the old vault or the new one, never half of one


def load_or_create_key() -> bytes:
    env = os.environ.get("MCP_VAULT_KEY", "").strip()
    if env:
        return env.encode()
    kf = _keyfile()
    if kf.exists():
        return kf.read_bytes().strip()
    key = Fernet.generate_key()
    _write_private(kf, key)
    return key


class Vault:
    def __init__(self, key: Optional[bytes] = None, path: Optional[Path] = None) -> None:
        self._fernet = Fernet(key or load_or_create_key())
        self._path = path or _vault_file()

    def _read_all(self) -> dict:
        if not self._path.exists():
            return {}
        blob = self._path.read_bytes()
        if not blob:
            return {}
        try:
            return json.loads(self._fernet.decrypt(blob).decode("utf-8"))
        except InvalidToken:
            raise VaultError("Wrong master key, or the vault is corrupt.") from None

    def _write_all(self, data: dict) -> None:
        _write_private(self._path, self._fernet.encrypt(json.dumps(data).encode("utf-8")))

    def set(self, name: str, value: str) -> None:
        if not value:
            raise VaultError("Refusing to store an empty secret.")
        data = self._read_all()
        data[name] = value
        self._write_all(data)

    def get(self, name: str) -> Optional[str]:
        return self._read_all().get(name)

    def has(self, name: str) -> bool:
        return name in self._read_all()

    def delete(self, name: str) -> bool:
        data = self._read_all()
        existed = data.pop(name, None) is not None
        if existed:
            self._write_all(data)
        return existed

    def names(self) -> list[str]:
        """Names only, never values. Names are encrypted on disk too."""
        return sorted(self._read_all())
