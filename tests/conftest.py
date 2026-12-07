"""Shared pytest fixtures for KeyBlock unit and integration tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from keyblock.security.fido2_provider import MockFido2Provider
from keyblock.storage.vault_store import VaultStore


@pytest.fixture
def vault_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide an isolated temporary vault directory and bind KEYBLOCK_DIR to it."""
    target = tmp_path / "keyblock_vault"
    target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("KEYBLOCK_DIR", str(target))
    return target


@pytest.fixture
def vault_store(vault_dir: Path) -> VaultStore:
    """Provide a VaultStore backed by the isolated temporary vault_dir."""
    return VaultStore(vault_dir)


@pytest.fixture
def mock_fido2() -> MockFido2Provider:
    """Provide a deterministic MockFido2Provider representing the primary YubiKey."""
    return MockFido2Provider(master_secret=b"primary-mock-yubikey-secret-0123")


@pytest.fixture
def wrong_fido2() -> MockFido2Provider:
    """Provide a deterministic MockFido2Provider representing a different YubiKey."""
    return MockFido2Provider(master_secret=b"wrong-mock-yubikey-secret-987654")
