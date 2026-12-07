"""Background QThread workers and modal busy overlay for FIDO2 YubiKey operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from keyblock.core.vault_service import VaultService
from keyblock.models import PendingChangeSet

WorkerOperation = Literal["setup", "read_vault", "store_pending"]

_ACTIVE_TASKS: set[tuple[YubiKeyWorker, YubiKeyBusyDialog | None]] = set()


class YubiKeyWorker(QThread):
    """Runs a VaultService FIDO2 operation off the Qt GUI thread."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        service: VaultService,
        operation: WorkerOperation,
        *,
        pending: PendingChangeSet | None = None,
        window_handle: int | None = None,
        force: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._service = service
        self._operation = operation
        self._pending = pending
        self._window_handle = window_handle
        self._force = force

    def run(self) -> None:
        """Execute the requested VaultService method in the worker thread."""
        try:
            if self._operation == "setup":
                result: Any = self._service.setup(
                    window_handle=self._window_handle,
                    force=self._force,
                )
            elif self._operation == "read_vault":
                result = self._service.read_vault(window_handle=self._window_handle)
            elif self._operation == "store_pending":
                if self._pending is None:
                    raise ValueError("PendingChangeSet is required for store_pending")
                result = self._service.store_pending(
                    self._pending,
                    window_handle=self._window_handle,
                )
            else:
                raise ValueError(f"Unsupported worker operation: {self._operation}")
        except Exception as exc:  # noqa: BLE001 - surface typed/runtime errors to UI
            self.failed.emit(str(exc) or exc.__class__.__name__)
            return
        self.succeeded.emit(result)


class YubiKeyBusyDialog(QDialog):
    """Modal busy overlay displayed while awaiting YubiKey Windows Security prompt."""

    def __init__(
        self,
        message: str = "Waiting for YubiKey — insert your YubiKey (if not inserted already)...",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._allow_close = False
        self.setWindowTitle("KeyBlock — YubiKey Verification")
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.CustomizeWindowHint
            | Qt.WindowType.WindowTitleHint
        )
        self.setModal(True)
        self.setFixedSize(420, 150)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)

        card = QFrame(self)
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(12)

        self.message_label = QLabel(message, card)
        self.message_label.setWordWrap(True)
        self.message_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.progress_bar = QProgressBar(card)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setTextVisible(False)

        self.hint_label = QLabel("Touch your YubiKey when prompted.", card)
        self.hint_label.setObjectName("MutedLabel")
        self.hint_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        card_layout.addWidget(self.message_label)
        card_layout.addWidget(self.progress_bar)
        card_layout.addWidget(self.hint_label)
        root.addWidget(card)

    def mark_finished(self) -> None:
        """Allow closing and dismiss the modal overlay."""
        self._allow_close = True
        self.accept()

    def reject(self) -> None:
        """Prevent Esc dismissal while a YubiKey operation is active."""
        if self._allow_close:
            super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Ignore user close attempts until the worker finishes."""
        if self._allow_close:
            super().closeEvent(event)
        else:
            event.ignore()


def run_yubikey_task(
    parent: QWidget | None,
    service: VaultService,
    operation: WorkerOperation,
    *,
    pending: PendingChangeSet | None = None,
    force: bool = False,
    message: str = "Waiting for YubiKey — insert your YubiKey (if not inserted already)...",
    on_success: Callable[[Any], None],
    on_error: Callable[[str], None] | None = None,
    show_busy: bool = True,
) -> YubiKeyWorker:
    """Launch a YubiKeyWorker with an optional non-blocking modal busy overlay."""
    window_handle = int(parent.winId()) if parent is not None else None
    worker = YubiKeyWorker(
        service=service,
        operation=operation,
        pending=pending,
        window_handle=window_handle,
        force=force,
        parent=parent,
    )
    busy_dialog: YubiKeyBusyDialog | None = (
        YubiKeyBusyDialog(message=message, parent=parent) if show_busy else None
    )
    task_ref = (worker, busy_dialog)
    _ACTIVE_TASKS.add(task_ref)

    outcome: dict[str, Any] = {"ok": None, "payload": None}

    def _on_succeeded(result: object) -> None:
        outcome["ok"] = True
        outcome["payload"] = result

    def _on_failed(err: str) -> None:
        outcome["ok"] = False
        outcome["payload"] = err

    def _on_finished() -> None:
        worker.wait()
        if busy_dialog is not None:
            busy_dialog.mark_finished()
            busy_dialog.deleteLater()
        _ACTIVE_TASKS.discard(task_ref)
        worker.deleteLater()

        if outcome["ok"] is True:
            on_success(outcome["payload"])
        elif outcome["ok"] is False and on_error is not None:
            on_error(str(outcome["payload"]))

    worker.succeeded.connect(_on_succeeded)
    worker.failed.connect(_on_failed)
    worker.finished.connect(_on_finished)

    if busy_dialog is not None:
        busy_dialog.open()
    worker.start()
    return worker
