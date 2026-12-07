"""QApplication bootstrap, setup-vs-main routing, and exit wipe hooks."""

from __future__ import annotations

import argparse
import atexit
import contextlib
import gc
import sys
import weakref
from collections.abc import Callable, Sequence
from pathlib import Path

from PySide6.QtWidgets import QApplication, QMainWindow

from keyblock.config import get_vault_dir
from keyblock.core.vault_service import VaultService
from keyblock.gui.main_window import MainWindow
from keyblock.gui.setup_window import SetupWindow
from keyblock.gui.theme import apply_theme
from keyblock.security.fido2_provider import Fido2Provider, WindowsFido2Provider
from keyblock.security.memory import harden_process
from keyblock.storage.vault_store import VaultStore


def _parse_args(argv: Sequence[str] | None = None) -> tuple[Path | None, list[str]]:
    parser = argparse.ArgumentParser(prog="keyblock", add_help=True)
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=None,
        help="Override the vault storage directory (defaults to %%APPDATA%%\\KeyBlock).",
    )
    ns, remaining = parser.parse_known_args(list(argv) if argv is not None else None)
    return ns.vault_dir, remaining


def create_application(qt_args: Sequence[str] | None = None) -> QApplication:
    """Return the active QApplication or initialize a themed one."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        apply_theme(existing)
        return existing
    app = QApplication(list(qt_args) if qt_args is not None else [sys.argv[0]])
    app.setApplicationName("KeyBlock")
    apply_theme(app)
    return app


def launch_gui(
    *,
    vault_dir: Path | None = None,
    fido2_provider: Fido2Provider | None = None,
    on_restart: Callable[[], None] | None = None,
) -> QMainWindow:
    """Create the initial SetupWindow or MainWindow and register exit wipe hooks."""
    store = VaultStore(get_vault_dir(vault_dir))
    provider = fido2_provider or WindowsFido2Provider()
    service = VaultService(store=store, fido2=provider)

    if not service.is_initialized():
        return SetupWindow(service=service, on_restart=on_restart)

    window = MainWindow(service=service)
    win_ref = weakref.ref(window)
    pending_ref = weakref.ref(window.pending)
    clipboard_ref = weakref.ref(window.clipboard_manager)

    def _wipe_on_exit() -> None:
        win = win_ref()
        if win is not None:
            with contextlib.suppress(RuntimeError):
                win.wipe_all()
        pending = pending_ref()
        if pending is not None:
            pending.wipe()
        clip = clipboard_ref()
        if clip is not None:
            with contextlib.suppress(RuntimeError):
                clip.clear_if_owned()
        gc.collect()

    app = QApplication.instance()
    if app is not None:
        app.aboutToQuit.connect(_wipe_on_exit)
    atexit.register(_wipe_on_exit)
    return window


def main(argv: Sequence[str] | None = None) -> int:
    """GUI entrypoint: harden process, route Setup vs Main, and run event loop."""
    harden_process()
    vault_dir, remaining = _parse_args(argv)
    app = create_application([sys.argv[0], *remaining])
    window = launch_gui(vault_dir=vault_dir)
    window.show()
    return app.exec()
