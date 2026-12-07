"""PyInstaller entry point for the KeyBlock GUI application."""

from __future__ import annotations

from keyblock.gui.app import main

if __name__ == "__main__":
    raise SystemExit(main())
