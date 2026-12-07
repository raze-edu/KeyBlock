"""Tests for strict memory zeroization, process hardening, and domain models."""

from __future__ import annotations

import ctypes
import subprocess
import sys

import pytest

from keyblock.models import Attribute, AttributeType, Block, PendingChangeSet
from keyblock.security.memory import (
    SecureBytes,
    harden_process,
    secure_zero_bytearray,
    secure_zero_memory,
)


def test_memory_module_does_not_import_pyside6() -> None:
    """memory.py must stay Qt-free so the CLI executable excludes PySide6."""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, keyblock.security.memory; assert 'PySide6' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_secure_zero_memory_overwrites_raw_buffer() -> None:
    raw = (ctypes.c_char * 16)(*([b"X"] * 16))
    addr = ctypes.addressof(raw)
    assert bytes(raw) == b"X" * 16

    secure_zero_memory(addr, 16)
    assert bytes(raw) == b"\x00" * 16


def test_secure_zero_bytearray_zeros_memory_before_clear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    buf = bytearray(b"super-secret-key")
    observed_before_clear: list[bytes] = []

    import keyblock.security.memory as mem_mod

    orig_zero_mem = mem_mod.secure_zero_memory

    def spy_zero_mem(address: int, length: int) -> None:
        orig_zero_mem(address, length)
        snapshot = (ctypes.c_char * length).from_address(address)
        observed_before_clear.append(bytes(snapshot))

    monkeypatch.setattr(mem_mod, "secure_zero_memory", spy_zero_mem)

    secure_zero_bytearray(buf)

    assert observed_before_clear == [b"\x00" * 16]
    assert len(buf) == 0


def test_secure_bytes_lifecycle_and_redaction() -> None:
    sb = SecureBytes.from_str("top-secret-password")
    assert len(sb) == len("top-secret-password")
    assert bool(sb) is True
    assert "top-secret-password" not in repr(sb)
    assert "top-secret-password" not in str(sb)
    assert repr(sb) == f"<SecureBytes [REDACTED len={len('top-secret-password')}]>"
    assert str(sb) == repr(sb)
    assert sb.to_ephemeral_str() == "top-secret-password"

    with sb.as_memoryview() as mv:
        assert bytes(mv) == b"top-secret-password"

    cloned = sb.clone()
    assert cloned == sb
    assert cloned is not sb

    sb.wipe()
    assert sb.is_wiped is True
    assert len(sb) == 0
    assert bool(sb) is False
    assert (cloned == sb) is False
    assert not cloned.is_wiped
    assert cloned.to_ephemeral_str() == "top-secret-password"
    cloned.wipe()

    with pytest.raises(ValueError, match="wiped"):
        sb.to_ephemeral_str()
    with pytest.raises(ValueError, match="wiped"):
        sb.as_memoryview()
    with pytest.raises(ValueError, match="wiped"):
        sb.clone()


def test_secure_bytes_context_manager_wipes_on_exception() -> None:
    with pytest.raises(RuntimeError, match="boom"), SecureBytes.from_str("ephemeral-key") as sb:
        assert sb.to_ephemeral_str() == "ephemeral-key"
        raise RuntimeError("boom")

    assert sb.is_wiped is True
    assert len(sb) == 0


def test_harden_process_runs_cleanly() -> None:
    harden_process()


def test_attribute_validation_and_number_type() -> None:
    num_attr = Attribute(
        name="  port  ",
        attr_type=AttributeType.NUMBER,
        value=SecureBytes.from_str("5432.5"),
    )
    assert num_attr.name == "port"

    with pytest.raises(ValueError, match="numeric"):
        Attribute(
            name="bad_num",
            attr_type=AttributeType.NUMBER,
            value=SecureBytes.from_str("not-a-number"),
        )

    with pytest.raises(ValueError, match="finite"):
        Attribute(
            name="nan_num",
            attr_type=AttributeType.NUMBER,
            value=SecureBytes.from_str("NaN"),
        )

    with pytest.raises(ValueError, match="empty"):
        Attribute(
            name="   ",
            attr_type=AttributeType.STRING,
            value=SecureBytes.from_str("val"),
        )


def test_pending_changeset_wipe_zeroes_all_nested_secure_bytes() -> None:
    s1 = SecureBytes.from_str("secret-one")
    s2 = SecureBytes.from_str("secret-two")
    s3 = SecureBytes.from_str("secret-three")

    block1 = Block(
        name="prod-db",
        attributes={"pw": Attribute("pw", AttributeType.PASSWORD, s1)},
    )
    block1_replacement = Block(
        name="prod-db",
        attributes={"pw": Attribute("pw", AttributeType.PASSWORD, s2)},
    )
    block2 = Block(
        name="staging-db",
        attributes={"pw": Attribute("pw", AttributeType.PASSWORD, s3)},
    )

    pending = PendingChangeSet()
    pending.stage_upsert(block1)
    assert not s1.is_wiped

    # Staging another upsert for the same block wipes the previous block's buffers.
    pending.stage_upsert(block1_replacement)
    assert s1.is_wiped
    assert not s2.is_wiped

    pending.stage_upsert(block2)
    assert pending.count() == 2
    summary = pending.summary()
    assert summary == [("prod-db", "UPSERT"), ("staging-db", "UPSERT")]
    assert "secret-two" not in repr(summary)

    # Staging a delete wipes any staged upsert for that block.
    pending.stage_delete("prod-db")
    assert s2.is_wiped
    assert pending.summary() == [("staging-db", "UPSERT"), ("prod-db", "DELETE")]

    pending.wipe()
    assert s3.is_wiped
    assert not pending.has_changes()
    assert pending.count() == 0
