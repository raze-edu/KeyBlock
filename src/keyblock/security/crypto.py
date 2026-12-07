"""Cryptographic key derivation and AES-256-GCM vault envelope operations."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from keyblock.config import RP_ID, VAULT_FORMAT_VERSION
from keyblock.security.memory import SecureBytes, secure_zero_bytearray

if TYPE_CHECKING:
    from keyblock.models import Block

CHECK_VALUE_PLAINTEXT = b"KEYBLOCK_VAULT_CHECK_OK_V1"
CHECK_KEY_INFO = b"keyblock-v1-check-key"
DATA_KEY_INFO = b"keyblock-v1-data-key"

KEY_SIZE_BYTES = 32
SALT_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12
PAYLOAD_SCHEMA_VERSION = 1

_REQUIRED_ENVELOPE_FIELDS = (
    "format_version",
    "rp_id",
    "credential_id",
    "prf_salt",
    "kdf_salt",
    "check_nonce",
    "check_ciphertext",
    "data_nonce",
    "data_ciphertext",
)


class VaultError(Exception):
    """Base exception for vault storage, authentication, and integrity errors."""


class VaultNotFoundError(VaultError):
    """Raised when the vault file does not exist on disk."""


class VaultCorruptedError(VaultError):
    """Raised when the vault envelope or payload is malformed or tampered with."""


class VaultAuthenticationError(VaultError):
    """Raised when the YubiKey key fails check-value verification."""


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VaultCorruptedError(f"Vault field '{field_name}' must be a non-empty string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultCorruptedError(f"Vault field '{field_name}' contains invalid base64") from exc


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64url_decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VaultCorruptedError(f"Vault field '{field_name}' must be a non-empty string")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise VaultCorruptedError(
            f"Vault field '{field_name}' contains invalid base64url"
        ) from exc
    if not decoded:
        raise VaultCorruptedError(f"Vault field '{field_name}' decoded to empty bytes")
    return decoded


def derive_keys(prf_secret: SecureBytes, kdf_salt: bytes) -> tuple[SecureBytes, SecureBytes]:
    """Derive domain-separated (check_key, data_key) from a FIDO2 PRF secret."""
    if not isinstance(prf_secret, SecureBytes) or prf_secret.is_wiped or len(prf_secret) == 0:
        raise ValueError("prf_secret must be a non-empty, unwiped SecureBytes")
    if not isinstance(kdf_salt, (bytes, bytearray, memoryview)) or len(kdf_salt) != SALT_SIZE_BYTES:
        raise ValueError(f"kdf_salt must be {SALT_SIZE_BYTES} bytes")

    with prf_secret.as_memoryview() as ikm:
        check_raw = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=KEY_SIZE_BYTES,
                salt=bytes(kdf_salt),
                info=CHECK_KEY_INFO,
            ).derive(ikm)
        )
        try:
            data_raw = bytearray(
                HKDF(
                    algorithm=hashes.SHA256(),
                    length=KEY_SIZE_BYTES,
                    salt=bytes(kdf_salt),
                    info=DATA_KEY_INFO,
                ).derive(ikm)
            )
        except Exception:
            secure_zero_bytearray(check_raw)
            raise

    check_key = SecureBytes(check_raw, take_ownership=True)
    try:
        data_key = SecureBytes(data_raw, take_ownership=True)
    except Exception:
        check_key.wipe()
        secure_zero_bytearray(data_raw)
        raise
    return check_key, data_key


def build_aad(
    format_version: int,
    rp_id: str,
    credential_id_b64: str,
    prf_salt_b64: str,
    kdf_salt_b64: str,
) -> bytes:
    """Build canonical UTF-8 JSON AAD binding vault header metadata to ciphertext."""
    header = {
        "format_version": format_version,
        "rp_id": rp_id,
        "credential_id": credential_id_b64,
        "prf_salt": prf_salt_b64,
        "kdf_salt": kdf_salt_b64,
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _serialize_blocks(blocks: dict[str, Block]) -> bytearray:
    payload = {
        "schema": PAYLOAD_SCHEMA_VERSION,
        "blocks": {
            block_name: {
                "updated_at": block.updated_at,
                "attributes": [
                    {
                        "name": attr.name,
                        "type": attr.attr_type.value,
                        "value": attr.value.to_ephemeral_str(),
                    }
                    for attr in block.attributes.values()
                ],
            }
            for block_name, block in blocks.items()
        },
    }
    return bytearray(json.dumps(payload, separators=(",", ":")), "utf-8")


def _deserialize_blocks(plaintext_buf: bytearray) -> dict[str, Block]:
    from keyblock.models import Attribute, AttributeType, Block

    try:
        payload = json.loads(plaintext_buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultCorruptedError("Decrypted vault payload is not valid JSON") from exc

    if not isinstance(payload, dict) or payload.get("schema") != PAYLOAD_SCHEMA_VERSION:
        raise VaultCorruptedError("Unsupported or invalid vault payload schema")

    raw_blocks = payload.get("blocks")
    if not isinstance(raw_blocks, dict):
        raise VaultCorruptedError("Vault payload 'blocks' must be an object")

    blocks: dict[str, Block] = {}
    try:
        for block_name, raw_block in raw_blocks.items():
            if not isinstance(block_name, str) or not isinstance(raw_block, dict):
                raise VaultCorruptedError("Malformed block entry in vault payload")
            updated_at = raw_block.get("updated_at")
            raw_attrs = raw_block.get("attributes")
            if not isinstance(updated_at, str) or not isinstance(raw_attrs, list):
                raise VaultCorruptedError(f"Malformed block metadata for '{block_name}'")

            attrs: dict[str, Attribute] = {}
            for raw_attr in raw_attrs:
                if not isinstance(raw_attr, dict):
                    raise VaultCorruptedError(f"Malformed attribute entry in '{block_name}'")
                attr_name = raw_attr.get("name")
                attr_type_raw = raw_attr.get("type")
                attr_value_raw = raw_attr.get("value")
                if (
                    not isinstance(attr_name, str)
                    or not isinstance(attr_type_raw, str)
                    or not isinstance(attr_value_raw, str)
                ):
                    raise VaultCorruptedError(f"Invalid attribute types in '{block_name}'")
                attr = Attribute(
                    name=attr_name,
                    attr_type=AttributeType(attr_type_raw),
                    value=SecureBytes.from_str(attr_value_raw),
                )
                if attr.name in attrs:
                    attr.wipe()
                    raise VaultCorruptedError(
                        f"Duplicate attribute '{attr.name}' in block '{block_name}'"
                    )
                attrs[attr.name] = attr

            block = Block(name=block_name, attributes=attrs, updated_at=updated_at)
            blocks[block.name] = block
    except VaultCorruptedError:
        for b in blocks.values():
            b.wipe()
        raise
    except (ValueError, TypeError) as exc:
        for b in blocks.values():
            b.wipe()
        raise VaultCorruptedError(f"Invalid vault payload data: {exc}") from exc

    return blocks


def encrypt_vault_envelope(
    prf_secret: SecureBytes,
    credential_id: bytes,
    prf_salt: bytes,
    kdf_salt: bytes,
    blocks: dict[str, Block],
    *,
    rp_id: str = RP_ID,
    format_version: int = VAULT_FORMAT_VERSION,
) -> dict[str, Any]:
    """Encrypt check value and blocks into a versioned JSON vault envelope."""
    if not credential_id:
        raise ValueError("credential_id must not be empty")
    if len(prf_salt) != SALT_SIZE_BYTES:
        raise ValueError(f"prf_salt must be {SALT_SIZE_BYTES} bytes")
    if len(kdf_salt) != SALT_SIZE_BYTES:
        raise ValueError(f"kdf_salt must be {SALT_SIZE_BYTES} bytes")

    credential_id_b64 = _b64url_encode(credential_id)
    prf_salt_b64 = _b64_encode(prf_salt)
    kdf_salt_b64 = _b64_encode(kdf_salt)
    aad = build_aad(format_version, rp_id, credential_id_b64, prf_salt_b64, kdf_salt_b64)

    check_nonce = os.urandom(NONCE_SIZE_BYTES)
    data_nonce = os.urandom(NONCE_SIZE_BYTES)

    plaintext_buf = _serialize_blocks(blocks)
    check_key, data_key = derive_keys(prf_secret, kdf_salt)
    try:
        with check_key, data_key:
            with check_key.as_memoryview() as ck_mv:
                check_ciphertext = AESGCM(ck_mv).encrypt(
                    check_nonce, CHECK_VALUE_PLAINTEXT, aad
                )
            with data_key.as_memoryview() as dk_mv, memoryview(plaintext_buf) as pt_mv:
                data_ciphertext = AESGCM(dk_mv).encrypt(data_nonce, pt_mv, aad)
    finally:
        secure_zero_bytearray(plaintext_buf)

    return {
        "format_version": format_version,
        "rp_id": rp_id,
        "credential_id": credential_id_b64,
        "prf_salt": prf_salt_b64,
        "kdf_salt": kdf_salt_b64,
        "check_nonce": _b64_encode(check_nonce),
        "check_ciphertext": _b64_encode(check_ciphertext),
        "data_nonce": _b64_encode(data_nonce),
        "data_ciphertext": _b64_encode(data_ciphertext),
    }


def decrypt_vault_envelope(
    prf_secret: SecureBytes,
    envelope: dict[str, Any],
) -> dict[str, Block]:
    """Verify check value and decrypt a vault envelope into Block objects."""
    if not isinstance(envelope, dict):
        raise VaultCorruptedError("Vault envelope must be a JSON object")

    for field_name in _REQUIRED_ENVELOPE_FIELDS:
        if field_name not in envelope:
            raise VaultCorruptedError(f"Vault envelope missing required field '{field_name}'")

    format_version = envelope["format_version"]
    if not isinstance(format_version, int) or format_version != VAULT_FORMAT_VERSION:
        raise VaultCorruptedError(f"Unsupported vault format_version: {format_version!r}")

    rp_id = envelope["rp_id"]
    if not isinstance(rp_id, str) or not rp_id:
        raise VaultCorruptedError("Vault field 'rp_id' must be a non-empty string")

    credential_id_b64 = envelope["credential_id"]
    prf_salt_b64 = envelope["prf_salt"]
    kdf_salt_b64 = envelope["kdf_salt"]

    # Validate encodings and lengths before deriving keys.
    _b64url_decode(credential_id_b64, "credential_id")
    prf_salt = _b64_decode(prf_salt_b64, "prf_salt")
    kdf_salt = _b64_decode(kdf_salt_b64, "kdf_salt")
    if len(prf_salt) != SALT_SIZE_BYTES or len(kdf_salt) != SALT_SIZE_BYTES:
        raise VaultCorruptedError("Invalid salt length in vault envelope")

    check_nonce = _b64_decode(envelope["check_nonce"], "check_nonce")
    data_nonce = _b64_decode(envelope["data_nonce"], "data_nonce")
    if len(check_nonce) != NONCE_SIZE_BYTES or len(data_nonce) != NONCE_SIZE_BYTES:
        raise VaultCorruptedError("Invalid nonce length in vault envelope")

    check_ciphertext = _b64_decode(envelope["check_ciphertext"], "check_ciphertext")
    data_ciphertext = _b64_decode(envelope["data_ciphertext"], "data_ciphertext")

    aad = build_aad(format_version, rp_id, credential_id_b64, prf_salt_b64, kdf_salt_b64)

    check_key, data_key = derive_keys(prf_secret, kdf_salt)
    plaintext_buf = bytearray()
    try:
        with check_key, data_key:
            try:
                with check_key.as_memoryview() as ck_mv:
                    check_plaintext = AESGCM(ck_mv).decrypt(check_nonce, check_ciphertext, aad)
            except InvalidTag as exc:
                raise VaultAuthenticationError(
                    "YubiKey authentication failed or vault header was modified"
                ) from exc

            if not hmac.compare_digest(check_plaintext, CHECK_VALUE_PLAINTEXT):
                raise VaultAuthenticationError("Vault check value mismatch")

            try:
                with data_key.as_memoryview() as dk_mv:
                    decrypted_payload = AESGCM(dk_mv).decrypt(data_nonce, data_ciphertext, aad)
            except InvalidTag as exc:
                raise VaultCorruptedError(
                    "Vault data payload failed integrity verification"
                ) from exc

            plaintext_buf = bytearray(decrypted_payload)
            return _deserialize_blocks(plaintext_buf)
    finally:
        secure_zero_bytearray(plaintext_buf)


def extract_envelope_credentials(envelope: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
    """Extract (credential_id, prf_salt, kdf_salt) raw bytes from an envelope."""
    if not isinstance(envelope, dict):
        raise VaultCorruptedError("Vault envelope must be a JSON object")
    credential_id = _b64url_decode(envelope.get("credential_id"), "credential_id")
    prf_salt = _b64_decode(envelope.get("prf_salt"), "prf_salt")
    kdf_salt = _b64_decode(envelope.get("kdf_salt"), "kdf_salt")
    if len(prf_salt) != SALT_SIZE_BYTES or len(kdf_salt) != SALT_SIZE_BYTES:
        raise VaultCorruptedError("Invalid salt length in vault envelope")
    return credential_id, prf_salt, kdf_salt
