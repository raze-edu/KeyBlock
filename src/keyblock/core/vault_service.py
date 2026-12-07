"""Vault orchestration service enforcing zero key caching."""

from __future__ import annotations

import gc
import os
from pathlib import Path

from keyblock.models import Block, PendingChangeSet
from keyblock.security.crypto import (
    SALT_SIZE_BYTES,
    VaultError,
    decrypt_vault_envelope,
    encrypt_vault_envelope,
    extract_envelope_credentials,
)
from keyblock.security.fido2_provider import Fido2Provider
from keyblock.storage.vault_store import VaultStore


class VaultService:
    """High-level vault operations wiring Fido2Provider, crypto, and VaultStore.

    Cryptographic keys (prf_secret, check_key, data_key) are never cached on self
    and only live inside local SecureBytes context managers per operation.
    """

    def __init__(self, store: VaultStore, fido2: Fido2Provider) -> None:
        self.store = store
        self.fido2 = fido2

    def is_initialized(self) -> bool:
        """Return True if the vault file already exists on disk."""
        return self.store.exists()

    def setup(self, window_handle: int | None = None, force: bool = False) -> Path:
        """Register a FIDO2 credential and initialize vault.kbv with an empty payload."""
        if self.store.exists() and not force:
            raise VaultError(
                f"Vault already exists at {self.store.vault_path}. "
                "Use force=True to re-initialize."
            )

        prf_salt = os.urandom(SALT_SIZE_BYTES)
        kdf_salt = os.urandom(SALT_SIZE_BYTES)
        credential_id, prf_secret = self.fido2.register_credential(
            prf_salt, window_handle=window_handle
        )
        try:
            with prf_secret:
                envelope = encrypt_vault_envelope(
                    prf_secret=prf_secret,
                    credential_id=credential_id,
                    prf_salt=prf_salt,
                    kdf_salt=kdf_salt,
                    blocks={},
                )
            return self.store.write_envelope_atomic(envelope)
        finally:
            gc.collect()

    def read_vault(self, window_handle: int | None = None) -> dict[str, Block]:
        """Authenticate via YubiKey, verify check value, and return decrypted blocks."""
        envelope = self.store.read_envelope()
        credential_id, prf_salt, _kdf_salt = extract_envelope_credentials(envelope)

        prf_secret = self.fido2.derive_secret(
            credential_id, prf_salt, window_handle=window_handle
        )
        try:
            with prf_secret:
                return decrypt_vault_envelope(prf_secret, envelope)
        finally:
            gc.collect()

    def store_pending(
        self,
        pending: PendingChangeSet,
        window_handle: int | None = None,
    ) -> int:
        """Decrypt vault, apply pending upserts/deletes, re-encrypt, and wipe pending."""
        if not pending.has_changes():
            return 0

        envelope = self.store.read_envelope()
        credential_id, prf_salt, kdf_salt = extract_envelope_credentials(envelope)

        prf_secret = self.fido2.derive_secret(
            credential_id, prf_salt, window_handle=window_handle
        )
        current_blocks: dict[str, Block] = {}
        try:
            with prf_secret:
                current_blocks = decrypt_vault_envelope(prf_secret, envelope)

                for delete_name in pending.deletes:
                    removed = current_blocks.pop(delete_name, None)
                    if removed is not None:
                        removed.wipe()

                for block_name, pending_block in pending.upserts.items():
                    existing = current_blocks.pop(block_name, None)
                    if existing is not None:
                        existing.wipe()
                    current_blocks[block_name] = pending_block.clone()

                new_envelope = encrypt_vault_envelope(
                    prf_secret=prf_secret,
                    credential_id=credential_id,
                    prf_salt=prf_salt,
                    kdf_salt=kdf_salt,
                    blocks=current_blocks,
                )

            self.store.write_envelope_atomic(new_envelope)
            applied_count = pending.count()
            pending.wipe()
            return applied_count
        finally:
            for block in current_blocks.values():
                block.wipe()
            current_blocks.clear()
            gc.collect()
