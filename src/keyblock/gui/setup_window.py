"""First-run FIDO2 YubiKey Setup Mode window."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QProcess, Qt, QTimer, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from keyblock.core.vault_service import VaultService
from keyblock.gui.theme import center_on_screen, create_app_icon, refresh_widget_style
from keyblock.gui.workers import YubiKeyWorker


class SetupWindow(QMainWindow):
    """Guides the user through first-run YubiKey registration and restarts cleanly."""

    setup_completed = Signal(Path)

    def __init__(
        self,
        service: VaultService,
        *,
        on_restart: Callable[[], None] | None = None,
        restart_delay_ms: int = 350,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.service = service
        self._on_restart = on_restart
        self._restart_delay_ms = max(0, int(restart_delay_ms))
        self._worker: YubiKeyWorker | None = None
        self._current_step = 1

        self.setWindowTitle("KeyBlock — First-Run Setup")
        self.setWindowIcon(create_app_icon())
        self.setFixedSize(520, 440)

        central = QWidget(self)
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)

        card = QFrame(central)
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 22, 24, 22)
        card_layout.setSpacing(16)

        title = QLabel("KeyBlock First-Run Setup", card)
        title.setObjectName("TitleLabel")

        subtitle = QLabel(
            f"Vault path: {self.service.store.vault_path}",
            card,
        )
        subtitle.setObjectName("MutedLabel")
        subtitle.setWordWrap(True)

        # 3-step progress indicator
        steps_row = QHBoxLayout()
        steps_row.setSpacing(8)
        self.step1_badge = QLabel("1. Connect YubiKey", card)
        self.step2_badge = QLabel("2. Passkey & Verify", card)
        self.step3_badge = QLabel("3. Vault Ready", card)
        for badge in (self.step1_badge, self.step2_badge, self.step3_badge):
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            steps_row.addWidget(badge, 1)

        self.status_label = QLabel(card)
        self.status_label.setWordWrap(True)
        self.status_label.setMinimumHeight(64)

        self.progress_bar = QProgressBar(card)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setVisible(False)

        self.error_label = QLabel(card)
        self.error_label.setObjectName("ErrorLabel")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.configure_button = QPushButton("Configure YubiKey", card)
        self.configure_button.setObjectName("AccentButton")
        self.configure_button.setMinimumWidth(180)
        self.configure_button.clicked.connect(self.start_setup)
        btn_row.addWidget(self.configure_button)
        btn_row.addStretch(1)

        card_layout.addWidget(title)
        card_layout.addWidget(subtitle)
        card_layout.addLayout(steps_row)
        card_layout.addWidget(self.status_label)
        card_layout.addWidget(self.progress_bar)
        card_layout.addWidget(self.error_label)
        card_layout.addStretch(1)
        card_layout.addLayout(btn_row)

        root.addWidget(card)
        self._set_step(1)
        center_on_screen(self)

    @property
    def current_step(self) -> int:
        """Return the active setup step (1, 2, or 3)."""
        return self._current_step

    def _set_step(self, step: int) -> None:
        self._current_step = step
        badges = (
            (1, self.step1_badge),
            (2, self.step2_badge),
            (3, self.step3_badge),
        )
        for idx, badge in badges:
            if idx < step or (step == 3 and idx == 3):
                badge.setObjectName("StepBadgeDone")
            elif idx == step:
                badge.setObjectName("StepBadgeActive")
            else:
                badge.setObjectName("StepBadgePending")
            refresh_widget_style(badge)

        if step == 1:
            self.status_label.setText(
                "Connect a FIDO2 YubiKey supporting the PRF / hmac-secret extension, "
                "then click Configure YubiKey to initialize your encrypted vault."
            )
            self.progress_bar.setVisible(False)
            self.configure_button.setEnabled(True)
        elif step == 2:
            self.status_label.setText(
                "Insert your YubiKey (if not inserted already) and touch it when prompted..."
            )
            self.progress_bar.setRange(0, 0)
            self.progress_bar.setVisible(True)
            self.configure_button.setEnabled(False)
        elif step == 3:
            self.status_label.setText(
                "Vault initialized with an encrypted cryptographic check value.\n"
                "Setup complete — restarting KeyBlock..."
            )
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(1)
            self.progress_bar.setVisible(True)
            self.configure_button.setEnabled(False)

    def start_setup(self) -> None:
        """Start FIDO2 registration and vault initialization off the GUI thread."""
        if self._worker is not None:
            return
        self.error_label.clear()
        self.error_label.setVisible(False)
        self._set_step(2)

        worker = YubiKeyWorker(
            service=self.service,
            operation="setup",
            window_handle=int(self.winId()),
            parent=self,
        )
        self._worker = worker
        outcome: dict[str, object] = {"ok": False, "payload": None}

        def _on_succeeded(vault_path: object) -> None:
            outcome["ok"] = True
            outcome["payload"] = vault_path

        def _on_failed(err: str) -> None:
            outcome["ok"] = False
            outcome["payload"] = err

        def _on_finished() -> None:
            worker.wait()
            self._worker = None
            worker.deleteLater()

            if outcome["ok"] is True:
                vault_path = outcome["payload"]
                self._set_step(3)
                if isinstance(vault_path, Path):
                    self.setup_completed.emit(vault_path)
                QTimer.singleShot(self._restart_delay_ms, self._trigger_restart)
            else:
                self._set_step(1)
                self.error_label.setText(f"Setup failed: {outcome['payload']}")
                self.error_label.setVisible(True)

        worker.succeeded.connect(_on_succeeded)
        worker.failed.connect(_on_failed)
        worker.finished.connect(_on_finished)
        worker.start()

    def _trigger_restart(self) -> None:
        if self._on_restart is not None:
            self._on_restart()
            return
        self._default_restart()

    @staticmethod
    def _default_restart() -> None:
        extra_args = list(sys.argv[1:])
        restart_args = (
            extra_args
            if getattr(sys, "frozen", False)
            else ["-m", "keyblock", *extra_args]
        )
        QProcess.startDetached(sys.executable, restart_args)
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Ensure any active setup worker finishes before closing the window."""
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(5000)
        super().closeEvent(event)
