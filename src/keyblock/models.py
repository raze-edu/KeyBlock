"""Domain data models for KeyBlock vault attributes, blocks, and pending changes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum

from keyblock.security.memory import SecureBytes

MAX_BLOCK_NAME_LENGTH = 128


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 Z string."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class AttributeType(StrEnum):
    """Supported typed attributes inside a vault block."""

    STRING = "string"
    NUMBER = "number"
    PASSWORD = "password"
    CERTIFICATE = "certificate"
    SESSION_COOKIE = "session_cookie"


class PendingOpType(StrEnum):
    """Types of staged pending operations."""

    UPSERT = "upsert"
    DELETE = "delete"


@dataclass
class Attribute:
    """A single named, typed secret or metadata attribute."""

    name: str
    attr_type: AttributeType
    value: SecureBytes

    def __post_init__(self) -> None:
        self.name = self.name.strip()
        if not self.name:
            raise ValueError("Attribute name must not be empty")
        if not isinstance(self.attr_type, AttributeType):
            self.attr_type = AttributeType(self.attr_type)
        if not isinstance(self.value, SecureBytes):
            raise TypeError("Attribute.value must be a SecureBytes instance")
        if self.value.is_wiped:
            raise ValueError(f"Attribute '{self.name}' value has been wiped")
        if self.attr_type is AttributeType.NUMBER:
            self._validate_number()

    def _validate_number(self) -> None:
        try:
            raw = self.value.to_ephemeral_str().strip()
            if not raw:
                raise ValueError(f"Attribute '{self.name}' requires a valid number")
            dec = Decimal(raw)
        except (UnicodeDecodeError, InvalidOperation) as exc:
            raise ValueError(f"Attribute '{self.name}' requires a valid numeric value") from exc
        if not dec.is_finite():
            raise ValueError(f"Attribute '{self.name}' must be a finite number")

    def clone(self) -> Attribute:
        """Create a deep copy with an independent SecureBytes buffer."""
        return Attribute(
            name=self.name,
            attr_type=self.attr_type,
            value=self.value.clone(),
        )

    def wipe(self) -> None:
        """Zeroize the underlying SecureBytes value."""
        self.value.wipe()


@dataclass
class Block:
    """A named collection of typed attributes stored in the vault."""

    name: str
    attributes: dict[str, Attribute] = field(default_factory=dict)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.name = self.name.strip()
        if not (1 <= len(self.name) <= MAX_BLOCK_NAME_LENGTH):
            raise ValueError(
                f"Block name must be between 1 and {MAX_BLOCK_NAME_LENGTH} characters"
            )
        normalized: dict[str, Attribute] = {}
        for key, attr in self.attributes.items():
            if key != attr.name:
                raise ValueError(
                    f"Attribute dictionary key '{key}' does not match attribute name '{attr.name}'"
                )
            normalized[attr.name] = attr
        self.attributes = normalized

    def clone(self) -> Block:
        """Create a deep copy of this block and all nested attribute secrets."""
        return Block(
            name=self.name,
            attributes={name: attr.clone() for name, attr in self.attributes.items()},
            updated_at=self.updated_at,
        )

    def wipe(self) -> None:
        """Zeroize every attribute in this block and clear the attributes mapping."""
        for attr in self.attributes.values():
            attr.wipe()
        self.attributes.clear()


@dataclass
class PendingChangeSet:
    """In-memory staged creations, overwrites, edits, and deletions awaiting Store."""

    upserts: dict[str, Block] = field(default_factory=dict)
    deletes: set[str] = field(default_factory=set)

    def stage_upsert(self, block: Block) -> None:
        """Stage a full block creation/replacement, wiping any prior staged version."""
        name = block.name
        self.deletes.discard(name)
        existing = self.upserts.get(name)
        if existing is not None and existing is not block:
            existing.wipe()
        self.upserts[name] = block

    def stage_delete(self, block_name: str) -> None:
        """Stage a block deletion, wiping any staged upsert for the same name."""
        name = block_name.strip()
        if not (1 <= len(name) <= MAX_BLOCK_NAME_LENGTH):
            raise ValueError(
                f"Block name must be between 1 and {MAX_BLOCK_NAME_LENGTH} characters"
            )
        existing = self.upserts.pop(name, None)
        if existing is not None:
            existing.wipe()
        self.deletes.add(name)

    def has_changes(self) -> bool:
        """Return True if at least one upsert or delete is staged."""
        return bool(self.upserts or self.deletes)

    def count(self) -> int:
        """Return total number of staged block operations."""
        return len(self.upserts) + len(self.deletes)

    def summary(self) -> list[tuple[str, str]]:
        """Return (block_name, 'UPSERT' | 'DELETE') tuples without any secret values."""
        items: list[tuple[str, str]] = [
            (name, PendingOpType.UPSERT.value.upper()) for name in self.upserts
        ]
        items.extend(
            (name, PendingOpType.DELETE.value.upper()) for name in sorted(self.deletes)
        )
        return items

    def wipe(self) -> None:
        """Zeroize all staged blocks and clear pending operations."""
        for block in self.upserts.values():
            block.wipe()
        self.upserts.clear()
        self.deletes.clear()
