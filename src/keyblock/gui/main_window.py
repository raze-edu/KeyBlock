"""Main KeyBlock 3-button hub window (Read, Create, Store)."""

from __future__ import annotations

import gc

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from keyblock.config import (
    CLIPBOARD_TTL_SECONDS,
    DEFAULT_SESSION_TTL_SECONDS,
    MAX_SESSION_TTL_SECONDS,
)
from keyblock.core.session import EphemeralVaultSession
from keyblock.core.vault_service import VaultService
from keyblock.gui.create_block_dialog import CreateBlockDialog
from keyblock.gui.read_edit_dialog import ReadEditDialog
from keyblock.gui.theme import center_on_screen, create_app_icon, refresh_widget_style
from keyblock.gui.widgets import SecureClipboardManager
from keyblock.gui.workers import YubiKeyWorker, run_yubikey_task
from keyblock.models import Block, PendingChangeSet


class MainWindow(QMainWindow):
    """Clean 3-button dark-mode hub (460x360) for Read, Create, and Store."""

    def __init__(
        self,
        service: VaultService,
        *,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        session_max_lifetime_seconds: float = MAX_SESSION_TTL_SECONDS,
        clipboard_ttl_seconds: float = CLIPBOARD_TTL_SECONDS,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.service = service
        self._session_ttl_seconds = float(session_ttl_seconds)
        self._session_max_lifetime_seconds = float(session_max_lifetime_seconds)

        self.pending = PendingChangeSet()
        self.clipboard_manager = SecureClipboardManager(
            ttl_seconds=clipboard_ttl_seconds,
            parent=self,
        )
        self.active_session: EphemeralVaultSession | None = None
        self.active_read_dialog: ReadEditDialog | None = None
        self.active_create_dialog: CreateBlockDialog | None = None
        self._active_worker: YubiKeyWorker | None = None

        self.setWindowTitle("KeyBlock")
        self.setWindowIcon(create_app_icon())
        self.resize(460, 360)
        self.setMinimumSize(440, 340)

        central = QWidget(self)
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(22, 20, 22, 18)
        root.setSpacing(14)

        # Header
        header_row = QHBoxLayout()
        header_row.setSpacing(10)
        title_label = QLabel("KeyBlock", central)
        title_label.setObjectName("TitleLabel")

        self.status_pill = QLabel("Vault Locked • Memory Clear", central)
        self.status_pill.setObjectName("StatusPill")

        header_row.addWidget(title_label)
        header_row.addStretch(1)
        header_row.addWidget(self.status_pill)

        # Center Card with 3 primary action buttons
        card = QFrame(central)
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 20, 20, 20)
        card_layout.setSpacing(12)

        self.read_button = QPushButton("Read", card)
        self.read_button.setObjectName("PrimaryReadButton")
        self.read_button.clicked.connect(self.on_read_clicked)

        self.create_button = QPushButton("Create", card)
        self.create_button.setObjectName("PrimaryCreateButton")
        self.create_button.clicked.connect(self.on_create_clicked)

        self.store_button = QPushButton("Store", card)
        self.store_button.setObjectName("PrimaryStoreButton")
        self.store_button.setProperty("pending", "false")
        self.store_button.clicked.connect(self.on_store_clicked)

        card_layout.addWidget(self.read_button)
        card_layout.addWidget(self.create_button)
        card_layout.addWidget(self.store_button)

        # Footer Bar
        footer_row = QHBoxLayout()
        footer_row.setSpacing(8)
        self.toast_label = QLabel("", central)
        self.toast_label.setObjectName("ToastLabel")
        self.toast_label.setWordWrap(True)

        self.discard_link = QPushButton("Discard pending changes", central)
        self.discard_link.setObjectName("LinkButton")
        self.discard_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.discard_link.setVisible(False)
        self.discard_link.clicked.connect(self.on_discard_clicked)

        footer_row.addWidget(self.toast_label, 1)
        footer_row.addWidget(self.discard_link)

        root.addLayout(header_row)
        root.addWidget(card, 1)
        root.addLayout(footer_row)

        self.refresh_pending_ui()
        center_on_screen(self)

    @property
    def is_busy(self) -> bool:
        """Return True while a background YubiKey worker is active."""
        return self._active_worker is not None

    def _set_toast(self, message: str, kind: str = "info") -> None:
        obj_name = {
            "info": "ToastLabel",
            "success": "ToastSuccess",
            "error": "ToastError",
        }.get(kind, "ToastLabel")
        self.toast_label.setObjectName(obj_name)
        self.toast_label.setText(message)
        refresh_widget_style(self.toast_label)

    def _set_session_pill(self, active: bool) -> None:
        if active:
            self.status_pill.setText("Session Active • Auto-Wipe Armed")
            self.status_pill.setObjectName("StatusPillActive")
        else:
            self.status_pill.setText("Vault Locked • Memory Clear")
            self.status_pill.setObjectName("StatusPill")
        refresh_widget_style(self.status_pill)

    def refresh_pending_ui(self) -> None:
        """Synchronize Store badge and Discard link visibility with PendingChangeSet."""
        count = self.pending.count()
        has_changes = self.pending.has_changes()
        if has_changes:
            self.store_button.setText(f"Store  [{count} pending]")
            self.store_button.setProperty("pending", "true")
        else:
            self.store_button.setText("Store")
            self.store_button.setProperty("pending", "false")
        refresh_widget_style(self.store_button)
        self.discard_link.setVisible(has_changes)

    def on_read_clicked(self) -> None:
        """Authenticate with YubiKey off-thread and open the Read/Edit dialog."""
        if self._active_worker is not None:
            return
        self._set_toast("")

        def _on_success(result: object) -> None:
            self._active_worker = None
            blocks = result if isinstance(result, dict) else {}
            self._open_read_session(blocks)

        def _on_error(err: str) -> None:
            self._active_worker = None
            self._set_toast(f"Read failed: {err}", kind="error")

        self._active_worker = run_yubikey_task(
            self,
            self.service,
            "read_vault",
            on_success=_on_success,
            on_error=_on_error,
        )

    def _open_read_session(self, blocks: dict[str, Block]) -> None:
        self.wipe_active_session()
        session = EphemeralVaultSession(
            blocks,
            ttl_seconds=self._session_ttl_seconds,
            max_lifetime_seconds=self._session_max_lifetime_seconds,
        )
        self.active_session = session
        self._set_session_pill(True)

        dialog = ReadEditDialog(
            session,
            self.pending,
            self.clipboard_manager,
            on_wiped=self._on_read_dialog_wiped,
            parent=self,
        )
        dialog.pending_updated.connect(self.refresh_pending_ui)
        dialog.finished.connect(self._on_read_dialog_finished)
        self.active_read_dialog = dialog
        dialog.open()

    def _on_read_dialog_wiped(self) -> None:
        self.active_session = None
        self._set_session_pill(False)
        self.refresh_pending_ui()
        self._set_toast("Vault session locked & memory wiped.", kind="info")

    def _on_read_dialog_finished(self, _result: int) -> None:
        dlg = self.active_read_dialog
        self.active_read_dialog = None
        if dlg is not None:
            dlg.wipe_and_close()
        self.refresh_pending_ui()

    def on_create_clicked(self) -> None:
        """Open CreateBlockDialog to stage a new named block without YubiKey."""
        if self.active_create_dialog is not None:
            return
        dialog = CreateBlockDialog(self.pending, parent=self)
        self.active_create_dialog = dialog

        def _on_staged(block_name: str) -> None:
            self._set_toast(f"Block '{block_name}' staged for update", kind="success")

        def _on_finished(_result: int) -> None:
            if self.active_create_dialog is dialog:
                self.active_create_dialog = None
            dialog.deleteLater()
            self.refresh_pending_ui()

        dialog.block_staged.connect(_on_staged)
        dialog.finished.connect(_on_finished)
        dialog.open()

    def on_store_clicked(self) -> None:
        """Commit pending changes to vault.kbv via YubiKey and wipe memory."""
        if self._active_worker is not None:
            return
        if not self.pending.has_changes():
            self._set_toast("No pending changes to store.", kind="info")
            return

        self._set_toast("")

        def _on_success(applied_count: object) -> None:
            self._active_worker = None
            self.wipe_active_session()
            self.refresh_pending_ui()
            self._set_toast(
                f"Stored {applied_count} change(s) & wiped memory.",
                kind="success",
            )

        def _on_error(err: str) -> None:
            self._active_worker = None
            self._set_toast(f"Store failed: {err}", kind="error")

        self._active_worker = run_yubikey_task(
            self,
            self.service,
            "store_pending",
            pending=self.pending,
            on_success=_on_success,
            on_error=_on_error,
        )

    def on_discard_clicked(self) -> None:
        """Wipe all staged pending changes after user clicks Discard link."""
        self.pending.wipe()
        gc.collect()
        self.refresh_pending_ui()
        if self.active_read_dialog is not None and not self.active_read_dialog._wiped_done:
            self.active_read_dialog.refresh_block_list()
        self._set_toast("Pending changes discarded & memory wiped.", kind="info")

    def wipe_active_session(self) -> None:
        """Immediately wipe any open decrypted session, dialog, and owned clipboard."""
        dlg = self.active_read_dialog
        self.active_read_dialog = None
        if dlg is not None:
            dlg.wipe_and_close()

        session = self.active_session
        self.active_session = None
        if session is not None:
            session.wipe()

        self.clipboard_manager.clear_if_owned()
        self._set_session_pill(False)
        gc.collect()

    def wipe_all(self) -> None:
        """Wipe active session, create dialog, pending changes, and owned clipboard."""
        self.wipe_active_session()
        create_dlg = self.active_create_dialog
        self.active_create_dialog = None
        if create_dlg is not None:
            create_dlg.scrub()
            create_dlg.reject()
            create_dlg.deleteLater()
        self.pending.wipe()
        self.refresh_pending_ui()
        gc.collect()

    def changeEvent(self, event: QEvent) -> None:
        """Trigger immediate memory wipe whenever the main window is minimized."""
        if (
            event.type() == QEvent.Type.WindowStateChange
            and bool(self.windowState() & Qt.WindowState.WindowMinimized)
        ):
            self.wipe_active_session()
        super().changeEvent(event)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Wipe all secret state and wait for any active worker before closing."""
        if self._active_worker is not None and self._active_worker.isRunning():
            self._active_worker.wait(5000)
        self.wipe_all()
        super().closeEvent(event)
