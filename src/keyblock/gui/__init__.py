"""PySide6 dark-mode GUI package for KeyBlock."""

from __future__ import annotations

from keyblock.gui.app import create_application, launch_gui, main
from keyblock.gui.create_block_dialog import CreateBlockDialog
from keyblock.gui.main_window import MainWindow
from keyblock.gui.read_edit_dialog import ReadEditDialog
from keyblock.gui.setup_window import SetupWindow

__all__ = [
    "CreateBlockDialog",
    "MainWindow",
    "ReadEditDialog",
    "SetupWindow",
    "create_application",
    "launch_gui",
    "main",
]
