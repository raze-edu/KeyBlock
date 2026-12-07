"""Ephemeral in-memory session manager with strict TTL and pending overlay."""

from __future__ import annotations

import contextlib
import gc
import math
import time
from typing import Self

from keyblock.config import DEFAULT_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS
from keyblock.models import Block, PendingChangeSet


class EphemeralVaultSession:
    """Holds decrypted vault blocks for a strictly bounded lifetime."""

    def __init__(
        self,
        blocks: dict[str, Block],
        *,
        ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        max_lifetime_seconds: float = MAX_SESSION_TTL_SECONDS,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_lifetime_seconds <= 0:
            raise ValueError("max_lifetime_seconds must be positive")

        now = time.monotonic()
        self.blocks: dict[str, Block] = dict(blocks)
        self.ttl_seconds = float(ttl_seconds)
        self.max_lifetime_seconds = float(max_lifetime_seconds)
        self.loaded_at = now
        self.last_activity_at = now
        self._wiped = False

    @property
    def is_wiped(self) -> bool:
        """Return True if this session has been wiped."""
        return self._wiped

    def is_expired(self) -> bool:
        """Return True if inactivity TTL or hard maximum lifetime has elapsed."""
        if self._wiped:
            return True
        now = time.monotonic()
        idle_elapsed = now - self.last_activity_at
        total_elapsed = now - self.loaded_at
        return idle_elapsed >= self.ttl_seconds or total_elapsed >= self.max_lifetime_seconds

    def remaining_seconds(self) -> int:
        """Return whole seconds remaining before auto-wipe (0 if expired or wiped)."""
        if self._wiped:
            return 0
        now = time.monotonic()
        idle_remaining = (self.last_activity_at + self.ttl_seconds) - now
        hard_remaining = (self.loaded_at + self.max_lifetime_seconds) - now
        remaining = min(idle_remaining, hard_remaining)
        if remaining <= 0:
            return 0
        return math.ceil(remaining)

    def touch(self) -> None:
        """Reset inactivity timer on user activity if session is still active."""
        if self._wiped or self.is_expired():
            return
        self.last_activity_at = time.monotonic()

    def merged_view(self, pending: PendingChangeSet) -> dict[str, tuple[Block | None, str]]:
        """Return combined block states without mutating decrypted baseline blocks.

        Status tags: ``'saved'``, ``'modified'``, ``'new'``, ``'deleted'``.
        """
        if self._wiped:
            raise ValueError("EphemeralVaultSession has been wiped")

        merged: dict[str, tuple[Block | None, str]] = {}
        for name, base_block in self.blocks.items():
            if name in pending.deletes:
                merged[name] = (None, "deleted")
            elif name in pending.upserts:
                merged[name] = (pending.upserts[name], "modified")
            else:
                merged[name] = (base_block, "saved")

        for name, pending_block in pending.upserts.items():
            if name not in self.blocks:
                merged[name] = (pending_block, "new")

        for name in pending.deletes:
            if name not in merged:
                merged[name] = (None, "deleted")

        return merged

    def wipe(self) -> None:
        """Zeroize all decrypted blocks held in this session and collect garbage."""
        if self._wiped:
            return
        try:
            for block in self.blocks.values():
                block.wipe()
            self.blocks.clear()
        finally:
            self._wiped = True
            gc.collect()

    def __enter__(self) -> Self:
        if self._wiped:
            raise ValueError("EphemeralVaultSession has already been wiped")
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.wipe()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.wipe()
