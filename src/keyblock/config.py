"""Configuration resolution and runtime constants for KeyBlock."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "KeyBlock"
VAULT_FILENAME = "vault.kbv"
VAULT_FORMAT_VERSION = 1

RP_ID = "keyblock.local"
RP_NAME = "KeyBlock Vault"
ORIGIN = "https://keyblock.local"

DEFAULT_SESSION_TTL_SECONDS = 45
MAX_SESSION_TTL_SECONDS = 300
CLIPBOARD_TTL_SECONDS = 15


def get_vault_dir(override: Path | str | None = None) -> Path:
    """Resolve the KeyBlock vault storage directory.

    Precedence:
    1. Explicit ``override`` argument
    2. ``KEYBLOCK_DIR`` environment variable
    3. ``%APPDATA%\\KeyBlock``
    4. Fallback ``~/AppData/Roaming/KeyBlock``
    """
    if override is not None:
        return Path(override).expanduser().resolve()

    env_dir = os.environ.get("KEYBLOCK_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()

    appdata = os.environ.get("APPDATA")
    if appdata:
        return (Path(appdata) / APP_NAME).resolve()

    return (Path.home() / "AppData" / "Roaming" / APP_NAME).resolve()
