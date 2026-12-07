"""Security primitives for KeyBlock (memory zeroization, crypto, FIDO2)."""

from __future__ import annotations

from keyblock.security.crypto import (
    CHECK_VALUE_PLAINTEXT,
    VaultAuthenticationError,
    VaultCorruptedError,
    VaultError,
    VaultNotFoundError,
    build_aad,
    decrypt_vault_envelope,
    derive_keys,
    encrypt_vault_envelope,
    extract_envelope_credentials,
)
from keyblock.security.fido2_provider import (
    Fido2Provider,
    MockFido2Provider,
    WindowsFido2Provider,
    YubiKeyCancelledError,
    YubiKeyError,
    YubiKeyNotFoundError,
    YubiKeyUnsupportedError,
)
from keyblock.security.memory import (
    SecureBytes,
    harden_process,
    secure_zero_bytearray,
    secure_zero_memory,
)

__all__ = [
    "CHECK_VALUE_PLAINTEXT",
    "Fido2Provider",
    "MockFido2Provider",
    "SecureBytes",
    "VaultAuthenticationError",
    "VaultCorruptedError",
    "VaultError",
    "VaultNotFoundError",
    "WindowsFido2Provider",
    "YubiKeyCancelledError",
    "YubiKeyError",
    "YubiKeyNotFoundError",
    "YubiKeyUnsupportedError",
    "build_aad",
    "decrypt_vault_envelope",
    "derive_keys",
    "encrypt_vault_envelope",
    "extract_envelope_credentials",
    "harden_process",
    "secure_zero_bytearray",
    "secure_zero_memory",
]
