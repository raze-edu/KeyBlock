"""End-to-end tests for VaultService and EphemeralVaultSession."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from keyblock.core.session import EphemeralVaultSession
from keyblock.core.vault_service import VaultService
from keyblock.models import Attribute, AttributeType, Block, PendingChangeSet
from keyblock.security.crypto import VaultAuthenticationError, VaultError, VaultNotFoundError
from keyblock.security.fido2_provider import (
    MockFido2Provider,
    WindowsFido2Provider,
    YubiKeyCancelledError,
)
from keyblock.security.memory import SecureBytes
from keyblock.storage.vault_store import VaultStore


def _make_block(name: str, attrs: dict[str, tuple[AttributeType, str]]) -> Block:
    return Block(
        name=name,
        attributes={
            k: Attribute(k, t, SecureBytes.from_str(v)) for k, (t, v) in attrs.items()
        },
    )


def test_setup_and_read_empty_vault(
    vault_store: VaultStore, mock_fido2: MockFido2Provider
) -> None:
    service = VaultService(vault_store, mock_fido2)
    assert not service.is_initialized()

    with pytest.raises(VaultNotFoundError):
        service.read_vault()

    vault_path = service.setup()
    assert vault_path == vault_store.vault_path
    assert service.is_initialized()

    with pytest.raises(VaultError, match="already exists"):
        service.setup()

    blocks = service.read_vault()
    assert blocks == {}


def test_create_without_prior_read_and_silent_overwrite(
    vault_store: VaultStore, mock_fido2: MockFido2Provider
) -> None:
    service = VaultService(vault_store, mock_fido2)
    service.setup()

    # Create block without calling read_vault() first.
    pending = PendingChangeSet()
    pending.stage_upsert(
        _make_block(
            "aws-prod",
            {
                "access_key": (AttributeType.STRING, "AKIA1111"),
                "secret": (AttributeType.PASSWORD, "old-secret"),
                "retries": (AttributeType.NUMBER, "3"),
            },
        )
    )
    applied = service.store_pending(pending)
    assert applied == 1
    assert not pending.has_changes()
    # Backup was created when vault.kbv was updated from setup's empty vault.
    assert vault_store.backup_path.is_file()

    # Create another block with the SAME name -> silent overwrite without prompting.
    pending2 = PendingChangeSet()
    pending2.stage_upsert(
        _make_block(
            "aws-prod",
            {
                "access_key": (AttributeType.STRING, "AKIA2222"),
                "cert": (AttributeType.CERTIFICATE, "-----BEGIN CERTIFICATE-----"),
                "cookie": (AttributeType.SESSION_COOKIE, "session=xyz"),
            },
        )
    )
    assert service.store_pending(pending2) == 1

    blocks = service.read_vault()
    try:
        assert list(blocks.keys()) == ["aws-prod"]
        b = blocks["aws-prod"]
        assert list(b.attributes.keys()) == ["access_key", "cert", "cookie"]
        assert b.attributes["access_key"].value.to_ephemeral_str() == "AKIA2222"
        assert "secret" not in b.attributes
    finally:
        for blk in blocks.values():
            blk.wipe()


def test_edit_delete_attribute_and_delete_block(
    vault_store: VaultStore, mock_fido2: MockFido2Provider
) -> None:
    service = VaultService(vault_store, mock_fido2)
    service.setup()

    pending = PendingChangeSet()
    pending.stage_upsert(
        _make_block(
            "block-a",
            {
                "k1": (AttributeType.STRING, "v1"),
                "k2": (AttributeType.PASSWORD, "v2"),
            },
        )
    )
    pending.stage_upsert(
        _make_block("block-b", {"token": (AttributeType.PASSWORD, "tok-b")})
    )
    assert service.store_pending(pending) == 2

    # Read, edit block-a (delete k2, update k1), and delete block-b.
    loaded = service.read_vault()
    edited_a = loaded["block-a"].clone()
    edited_a.attributes.pop("k2").wipe()
    edited_a.attributes["k1"].wipe()
    edited_a.attributes["k1"] = Attribute(
        "k1", AttributeType.STRING, SecureBytes.from_str("v1-updated")
    )
    for blk in loaded.values():
        blk.wipe()

    pending_edit = PendingChangeSet()
    pending_edit.stage_upsert(edited_a)
    pending_edit.stage_delete("block-b")
    assert service.store_pending(pending_edit) == 2

    after = service.read_vault()
    try:
        assert list(after.keys()) == ["block-a"]
        assert list(after["block-a"].attributes.keys()) == ["k1"]
        assert after["block-a"].attributes["k1"].value.to_ephemeral_str() == "v1-updated"
    finally:
        for blk in after.values():
            blk.wipe()


def test_wrong_yubikey_rejected_and_pending_preserved_on_cancel(
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
    wrong_fido2: MockFido2Provider,
) -> None:
    primary = VaultService(vault_store, mock_fido2)
    primary.setup()

    wrong = VaultService(vault_store, wrong_fido2)
    with pytest.raises(VaultAuthenticationError):
        wrong.read_vault()

    # Pending updates must NOT be wiped if YubiKey prompt is cancelled or wrong key used.
    secret_buf = SecureBytes.from_str("keep-me-safe")
    pending = PendingChangeSet()
    pending.stage_upsert(
        Block("keep", {"pw": Attribute("pw", AttributeType.PASSWORD, secret_buf)})
    )

    mock_fido2.simulate_cancel = True
    with pytest.raises(YubiKeyCancelledError):
        primary.store_pending(pending)
    assert not secret_buf.is_wiped
    assert pending.has_changes()

    mock_fido2.simulate_cancel = False
    assert primary.store_pending(pending) == 1
    assert secret_buf.is_wiped
    assert not pending.has_changes()


def test_vault_service_caches_no_keys(
    vault_store: VaultStore, mock_fido2: MockFido2Provider
) -> None:
    service = VaultService(vault_store, mock_fido2)
    service.setup()
    blocks = service.read_vault()
    for blk in blocks.values():
        blk.wipe()

    assert set(service.__dict__.keys()) == {"store", "fido2"}


def test_ephemeral_session_ttl_hard_cap_merged_view_and_wipe() -> None:
    saved_secret = SecureBytes.from_str("saved-pw")
    new_secret = SecureBytes.from_str("new-pw")
    mod_secret = SecureBytes.from_str("mod-pw")

    b_saved = Block("saved-blk", {"pw": Attribute("pw", AttributeType.PASSWORD, saved_secret)})
    b_to_mod = Block(
        "mod-blk", {"pw": Attribute("pw", AttributeType.PASSWORD, SecureBytes.from_str("old"))}
    )
    b_to_del = Block(
        "del-blk", {"pw": Attribute("pw", AttributeType.PASSWORD, SecureBytes.from_str("del"))}
    )

    session = EphemeralVaultSession(
        {"saved-blk": b_saved, "mod-blk": b_to_mod, "del-blk": b_to_del},
        ttl_seconds=0.15,
        max_lifetime_seconds=0.30,
    )

    pending = PendingChangeSet()
    pending.stage_upsert(
        Block("mod-blk", {"pw": Attribute("pw", AttributeType.PASSWORD, mod_secret)})
    )
    pending.stage_upsert(
        Block("new-blk", {"pw": Attribute("pw", AttributeType.PASSWORD, new_secret)})
    )
    pending.stage_delete("del-blk")

    merged = session.merged_view(pending)
    assert merged["saved-blk"] == (b_saved, "saved")
    assert merged["mod-blk"][1] == "modified"
    assert merged["mod-blk"][0] is pending.upserts["mod-blk"]
    assert merged["new-blk"][1] == "new"
    assert merged["del-blk"] == (None, "deleted")
    # Baseline session blocks remain untouched.
    assert session.blocks["mod-blk"].attributes["pw"].value.to_ephemeral_str() == "old"

    assert not session.is_expired()
    assert session.remaining_seconds() >= 1

    # Touching resets inactivity TTL, but hard cap still expires after 0.30s.
    time.sleep(0.10)
    session.touch()
    assert not session.is_expired()

    time.sleep(0.25)
    assert session.is_expired()
    assert session.remaining_seconds() == 0

    session.wipe()
    assert session.is_wiped
    assert saved_secret.is_wiped
    assert session.blocks == {}
    # Pending secrets are independent of session wipe.
    assert not mod_secret.is_wiped
    pending.wipe()
    assert mod_secret.is_wiped
    assert new_secret.is_wiped


def test_windows_fido2_provider_requests_security_key_directly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify WindowsFido2Provider passes security-key hints so Windows skips device-type picker."""
    captured: dict[str, dict[str, object]] = {}
    fake_cred_id = b"\xaa" * 16
    fake_secret = b"\xbb" * 32

    class _FakeClient:
        def make_credential(self, options: dict[str, object]) -> object:
            captured["make_credential"] = options
            return SimpleNamespace(
                raw_id=fake_cred_id,
                response=SimpleNamespace(
                    attestation_object=SimpleNamespace(
                        auth_data=SimpleNamespace(
                            credential_data=SimpleNamespace(credential_id=fake_cred_id)
                        )
                    )
                ),
                client_extension_results=SimpleNamespace(
                    prf=SimpleNamespace(enabled=True, results=SimpleNamespace(first=fake_secret))
                ),
            )

        def get_assertion(self, options: dict[str, object]) -> object:
            captured["get_assertion"] = options
            assertion = SimpleNamespace(
                client_extension_results=SimpleNamespace(
                    prf=SimpleNamespace(enabled=True, results=SimpleNamespace(first=fake_secret))
                )
            )
            return SimpleNamespace(get_response=lambda _idx: assertion)

    provider = WindowsFido2Provider()
    monkeypatch.setattr(provider, "_create_client", lambda window_handle=None: _FakeClient())

    salt = b"\x11" * 32
    cred_id, reg_secret = provider.register_credential(salt)
    try:
        assert cred_id == fake_cred_id
        assert bytes(reg_secret.as_memoryview()) == fake_secret
    finally:
        reg_secret.wipe()

    derived = provider.derive_secret(fake_cred_id, salt)
    try:
        assert bytes(derived.as_memoryview()) == fake_secret
    finally:
        derived.wipe()

    mc_opts = captured["make_credential"]
    assert mc_opts["hints"] == ["security-key"]
    assert mc_opts["authenticatorSelection"]["authenticatorAttachment"] == "cross-platform"  # type: ignore[index]

    ga_opts = captured["get_assertion"]
    assert ga_opts["hints"] == ["security-key"]
    allow_creds = ga_opts["allowCredentials"]
    assert isinstance(allow_creds, list) and len(allow_creds) == 1
    assert allow_creds[0]["transports"] == ["usb", "nfc"]
