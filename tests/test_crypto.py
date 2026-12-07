"""Tests for HKDF key derivation, AES-256-GCM encryption, AAD binding, and VaultStore."""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest

from keyblock.models import Attribute, AttributeType, Block
from keyblock.security.crypto import (
    VaultAuthenticationError,
    VaultCorruptedError,
    VaultNotFoundError,
    build_aad,
    decrypt_vault_envelope,
    derive_keys,
    encrypt_vault_envelope,
)
from keyblock.security.memory import SecureBytes
from keyblock.storage.vault_store import VaultStore


def _sample_blocks() -> dict[str, Block]:
    return {
        "prod-cluster": Block(
            name="prod-cluster",
            attributes={
                "host": Attribute("host", AttributeType.STRING, SecureBytes.from_str("db.local")),
                "port": Attribute("port", AttributeType.NUMBER, SecureBytes.from_str("5432")),
                "password": Attribute(
                    "password", AttributeType.PASSWORD, SecureBytes.from_str("s3cr3t!Pass")
                ),
                "tls_cert": Attribute(
                    "tls_cert",
                    AttributeType.CERTIFICATE,
                    SecureBytes.from_str(
                        "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"
                    ),
                ),
                "session": Attribute(
                    "session",
                    AttributeType.SESSION_COOKIE,
                    SecureBytes.from_str("sid=abc123; HttpOnly; Secure"),
                ),
            },
            updated_at="2026-12-07T12:00:00Z",
        )
    }


def test_derive_keys_domain_separation() -> None:
    salt = os.urandom(32)
    with SecureBytes(b"\x11" * 32) as prf_secret:
        check_key, data_key = derive_keys(prf_secret, salt)
        with check_key, data_key:
            assert len(check_key) == 32
            assert len(data_key) == 32
            assert check_key != data_key


def test_round_trip_all_attribute_types() -> None:
    cred_id = b"cred-id-1234"
    prf_salt = os.urandom(32)
    kdf_salt = os.urandom(32)
    blocks = _sample_blocks()

    with SecureBytes(os.urandom(32)) as prf_secret:
        envelope = encrypt_vault_envelope(prf_secret, cred_id, prf_salt, kdf_salt, blocks)
        decrypted = decrypt_vault_envelope(prf_secret, envelope)

    try:
        assert list(decrypted.keys()) == ["prod-cluster"]
        b = decrypted["prod-cluster"]
        assert b.updated_at == "2026-12-07T12:00:00Z"
        assert b.attributes["host"].attr_type is AttributeType.STRING
        assert b.attributes["host"].value.to_ephemeral_str() == "db.local"
        assert b.attributes["port"].attr_type is AttributeType.NUMBER
        assert b.attributes["port"].value.to_ephemeral_str() == "5432"
        assert b.attributes["password"].attr_type is AttributeType.PASSWORD
        assert b.attributes["password"].value.to_ephemeral_str() == "s3cr3t!Pass"
        assert b.attributes["tls_cert"].attr_type is AttributeType.CERTIFICATE
        assert "BEGIN CERTIFICATE" in b.attributes["tls_cert"].value.to_ephemeral_str()
        assert b.attributes["session"].attr_type is AttributeType.SESSION_COOKIE
        assert b.attributes["session"].value.to_ephemeral_str() == "sid=abc123; HttpOnly; Secure"
    finally:
        for block in blocks.values():
            block.wipe()
        for block in decrypted.values():
            block.wipe()


def test_wrong_key_rejected_with_authentication_error() -> None:
    cred_id = b"cred-id-1234"
    prf_salt = os.urandom(32)
    kdf_salt = os.urandom(32)
    blocks = _sample_blocks()

    try:
        with SecureBytes(b"\xaa" * 32) as right_secret:
            envelope = encrypt_vault_envelope(right_secret, cred_id, prf_salt, kdf_salt, blocks)
    finally:
        for b in blocks.values():
            b.wipe()

    with SecureBytes(b"\xbb" * 32) as wrong_secret, pytest.raises(VaultAuthenticationError):
        decrypt_vault_envelope(wrong_secret, envelope)


def test_check_ciphertext_tampering_rejected() -> None:
    cred_id = b"cred-id"
    prf_salt = os.urandom(32)
    kdf_salt = os.urandom(32)

    with SecureBytes(b"\x33" * 32) as prf_secret:
        envelope = encrypt_vault_envelope(prf_secret, cred_id, prf_salt, kdf_salt, {})
        raw = bytearray(base64.b64decode(envelope["check_ciphertext"]))
        raw[0] ^= 0xFF
        envelope["check_ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")

        with pytest.raises(VaultAuthenticationError):
            decrypt_vault_envelope(prf_secret, envelope)


@pytest.mark.parametrize("tamper_field", ["rp_id", "credential_id", "prf_salt", "kdf_salt"])
def test_aad_header_tampering_rejected(tamper_field: str) -> None:
    cred_id = b"cred-id-aad"
    prf_salt = os.urandom(32)
    kdf_salt = os.urandom(32)

    with SecureBytes(b"\x44" * 32) as prf_secret:
        envelope = encrypt_vault_envelope(prf_secret, cred_id, prf_salt, kdf_salt, {})
        if tamper_field == "rp_id":
            envelope["rp_id"] = "evil.local"
        elif tamper_field == "credential_id":
            envelope["credential_id"] = base64.urlsafe_b64encode(b"other-cred").decode("ascii")
        else:
            envelope[tamper_field] = base64.b64encode(os.urandom(32)).decode("ascii")

        with pytest.raises(VaultAuthenticationError):
            decrypt_vault_envelope(prf_secret, envelope)


def test_build_aad_is_canonical() -> None:
    aad1 = build_aad(1, "keyblock.local", "Y3JlZA==", "cHJm", "a2Rm")
    assert b" " not in aad1
    assert aad1.startswith(b'{"credential_id":')


def test_nonce_uniqueness_across_saves() -> None:
    cred_id = b"cred-id"
    prf_salt = os.urandom(32)
    kdf_salt = os.urandom(32)

    with SecureBytes(b"\x55" * 32) as prf_secret:
        env1 = encrypt_vault_envelope(prf_secret, cred_id, prf_salt, kdf_salt, {})
        env2 = encrypt_vault_envelope(prf_secret, cred_id, prf_salt, kdf_salt, {})

    assert env1["check_nonce"] != env2["check_nonce"]
    assert env1["data_nonce"] != env2["data_nonce"]


def test_vault_store_atomic_write_and_backup_rotation(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "nested")
    assert not store.exists()
    with pytest.raises(VaultNotFoundError):
        store.read_envelope()

    store.write_envelope_atomic({"format_version": 1, "seq": 1})
    assert store.exists()
    assert not store.backup_path.exists()
    assert not store.tmp_path.exists()
    assert store.read_envelope()["seq"] == 1

    store.write_envelope_atomic({"format_version": 1, "seq": 2})
    assert store.read_envelope()["seq"] == 2
    assert store.backup_path.exists()
    assert '"seq": 1' in store.backup_path.read_text(encoding="utf-8")
    assert not store.tmp_path.exists()

    store.vault_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        store.read_envelope()
