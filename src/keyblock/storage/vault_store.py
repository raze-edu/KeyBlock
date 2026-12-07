"""Atomic file persistence for the encrypted KeyBlock vault."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from keyblock.config import VAULT_FILENAME
from keyblock.security.crypto import VaultCorruptedError, VaultNotFoundError


class VaultStore:
    """Manages atomic reads, backup rotation, and writes of vault.kbv."""

    def __init__(self, vault_dir: Path | str) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_path = self.vault_dir / VAULT_FILENAME
        self.backup_path = self.vault_dir / f"{VAULT_FILENAME}.bak"
        self.tmp_path = self.vault_dir / f"{VAULT_FILENAME}.tmp"

    def exists(self) -> bool:
        """Return True if the primary vault file exists on disk."""
        return self.vault_path.is_file()

    def read_envelope(self) -> dict[str, Any]:
        """Read and parse the JSON vault envelope from disk."""
        if not self.exists():
            raise VaultNotFoundError(f"Vault file not found at {self.vault_path}")
        try:
            raw = self.vault_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptedError(f"Unable to read vault file: {exc}") from exc

        if not isinstance(data, dict):
            raise VaultCorruptedError("Vault file root must be a JSON object")
        return data

    def write_envelope_atomic(self, envelope: dict[str, Any]) -> Path:
        """Write envelope to .tmp, fsync, rotate existing vault to .bak, and os.replace."""
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(envelope, indent=2) + "\n"

        with self.tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())

        if self.vault_path.exists():
            shutil.copy2(self.vault_path, self.backup_path)

        os.replace(self.tmp_path, self.vault_path)
        return self.vault_path
