"""Vault storage package."""

from __future__ import annotations

from keyblock.security.crypto import (
    VaultAuthenticationError,
    VaultCorruptedError,
    VaultError,
    VaultNotFoundError,
)
from keyblock.storage.vault_store import VaultStore

__all__ = [
    "VaultAuthenticationError",
    "VaultCorruptedError",
    "VaultError",
    "VaultNotFoundError",
    "VaultStore",
]
