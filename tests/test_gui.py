"""Automated pytest-qt GUI tests for KeyBlock dark-mode interface."""

from __future__ import annotations

from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QFileDialog, QLineEdit
from pytestqt.qtbot import QtBot

from keyblock.core.session import EphemeralVaultSession
from keyblock.core.vault_service import VaultService
from keyblock.gui.app import launch_gui
from keyblock.gui.create_block_dialog import CreateBlockDialog
from keyblock.gui.main_window import MainWindow
from keyblock.gui.read_edit_dialog import ReadEditDialog
from keyblock.gui.setup_window import SetupWindow
from keyblock.gui.theme import apply_theme
from keyblock.gui.widgets import (
    AttributeValueWidget,
    SecureClipboardManager,
    scrub_text_widget,
)
from keyblock.models import Attribute, AttributeType, Block, PendingChangeSet
from keyblock.security.fido2_provider import MockFido2Provider
from keyblock.security.memory import SecureBytes
from keyblock.storage.vault_store import VaultStore


def _make_initialized_service(
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
    initial_blocks: dict[str, Block] | None = None,
) -> VaultService:
    service = VaultService(vault_store, mock_fido2)
    service.setup()
    if initial_blocks:
        pending = PendingChangeSet()
        for block in initial_blocks.values():
            pending.stage_upsert(block)
        service.store_pending(pending)
    return service


def test_app_routing_setup_vs_main(
    qtbot: QtBot,
    vault_dir: Path,
    mock_fido2: MockFido2Provider,
) -> None:
    app = QApplication.instance()
    assert isinstance(app, QApplication)
    apply_theme(app)

    win1 = launch_gui(vault_dir=vault_dir, fido2_provider=mock_fido2)
    qtbot.addWidget(win1)
    assert isinstance(win1, SetupWindow)
    win1.close()

    service = VaultService(VaultStore(vault_dir), mock_fido2)
    service.setup()

    win2 = launch_gui(vault_dir=vault_dir, fido2_provider=mock_fido2)
    qtbot.addWidget(win2)
    assert isinstance(win2, MainWindow)
    win2.close()


def test_setup_window_registers_and_triggers_restart(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    service = VaultService(vault_store, mock_fido2)
    restarted = {"called": False}

    def _on_restart() -> None:
        restarted["called"] = True

    window = SetupWindow(service, on_restart=_on_restart, restart_delay_ms=10)
    qtbot.addWidget(window)
    window.show()

    assert window.current_step == 1
    qtbot.mouseClick(window.configure_button, Qt.MouseButton.LeftButton)

    qtbot.waitUntil(lambda: restarted["called"] is True, timeout=4000)
    assert window.current_step == 3
    assert service.is_initialized()


def test_main_window_hub_create_pending_and_discard(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    service = _make_initialized_service(vault_store, mock_fido2)
    window = MainWindow(service)
    qtbot.addWidget(window)
    window.show()

    assert window.read_button.text() == "Read"
    assert window.create_button.text() == "Create"
    assert window.store_button.text() == "Store"
    assert not window.discard_link.isVisible()

    qtbot.mouseClick(window.create_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_create_dialog is not None, timeout=2000)

    dlg = window.active_create_dialog
    assert dlg is not None
    dlg.block_name_edit.setText("prod-aws")

    row0 = dlg.attribute_rows[0]
    row0.name_edit.setText("region")
    row0.value_widget.set_text("eu-central-1")

    qtbot.mouseClick(dlg.add_attribute_button, Qt.MouseButton.LeftButton)
    row1 = dlg.attribute_rows[1]
    row1.name_edit.setText("api_secret")
    pw_idx = row1.type_combo.findData(AttributeType.PASSWORD)
    row1.type_combo.setCurrentIndex(pw_idx)
    row1.value_widget.set_text("s3cr3t-value")

    qtbot.mouseClick(dlg.ok_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_create_dialog is None, timeout=2000)

    assert window.pending.has_changes()
    assert window.pending.count() == 1
    assert window.store_button.text() == "Store  [1 pending]"
    assert window.discard_link.isVisible()
    assert dlg.block_name_edit.text() == ""

    qtbot.mouseClick(window.discard_link, Qt.MouseButton.LeftButton)
    assert not window.pending.has_changes()
    assert window.store_button.text() == "Store"
    assert not window.discard_link.isVisible()


def test_create_dialog_validation_and_cancel_scrubs(qtbot: QtBot) -> None:
    pending = PendingChangeSet()
    dlg = CreateBlockDialog(pending)
    qtbot.addWidget(dlg)
    dlg.show()

    dlg.block_name_edit.setText("bad-num-block")
    row = dlg.attribute_rows[0]
    row.name_edit.setText("port")
    num_idx = row.type_combo.findData(AttributeType.NUMBER)
    row.type_combo.setCurrentIndex(num_idx)
    row.value_widget.set_text("not-a-number")

    qtbot.mouseClick(dlg.ok_button, Qt.MouseButton.LeftButton)
    assert dlg.isVisible()
    assert dlg.error_label.isVisible()
    assert not pending.has_changes()

    qtbot.mouseClick(dlg.cancel_button, Qt.MouseButton.LeftButton)
    assert not pending.has_changes()
    assert dlg.block_name_edit.text() == ""
    assert row.name_edit.text() == ""
    assert row.value_widget.text() == ""


def test_store_and_silent_overwrite(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    service = _make_initialized_service(vault_store, mock_fido2)
    window = MainWindow(service)
    qtbot.addWidget(window)
    window.show()

    # Stage and store v1
    b1 = Block(
        name="service-a",
        attributes={
            "token": Attribute(
                name="token",
                attr_type=AttributeType.PASSWORD,
                value=SecureBytes.from_str("token-v1"),
            )
        },
    )
    window.pending.stage_upsert(b1)
    window.refresh_pending_ui()
    qtbot.mouseClick(window.store_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: not window.is_busy and not window.pending.has_changes(), timeout=4000)

    # Create duplicate block name and Store -> silently overwrites without dialog
    qtbot.mouseClick(window.create_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_create_dialog is not None, timeout=2000)
    dlg = window.active_create_dialog
    assert dlg is not None
    dlg.block_name_edit.setText("service-a")
    row = dlg.attribute_rows[0]
    row.name_edit.setText("token")
    row.type_combo.setCurrentIndex(row.type_combo.findData(AttributeType.PASSWORD))
    row.value_widget.set_text("token-v2")
    qtbot.mouseClick(dlg.ok_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_create_dialog is None, timeout=2000)

    qtbot.mouseClick(window.store_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: not window.is_busy and not window.pending.has_changes(), timeout=4000)

    stored = service.read_vault()
    try:
        assert stored["service-a"].attributes["token"].value.to_ephemeral_str() == "token-v2"
    finally:
        for blk in stored.values():
            blk.wipe()


def test_read_edit_delete_and_store_flow(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    initial = {
        "db-prod": Block(
            name="db-prod",
            attributes={
                "host": Attribute(
                    name="host",
                    attr_type=AttributeType.STRING,
                    value=SecureBytes.from_str("old.db.internal"),
                )
            },
        ),
        "legacy-app": Block(
            name="legacy-app",
            attributes={
                "key": Attribute(
                    name="key",
                    attr_type=AttributeType.PASSWORD,
                    value=SecureBytes.from_str("legacy-secret"),
                )
            },
        ),
    }
    service = _make_initialized_service(vault_store, mock_fido2, initial)
    window = MainWindow(service)
    qtbot.addWidget(window)
    window.show()

    qtbot.mouseClick(window.read_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_read_dialog is not None, timeout=4000)
    dlg = window.active_read_dialog
    assert dlg is not None
    session = window.active_session
    assert session is not None

    # Filter to db-prod and edit
    dlg.search_edit.setText("db")
    assert dlg.block_list.count() == 1
    dlg.block_list.setCurrentRow(0)
    dlg.attribute_rows[0].value_widget.set_text("new.db.internal")
    qtbot.mouseClick(dlg.apply_button, Qt.MouseButton.LeftButton)

    # Clear filter and delete legacy-app
    dlg.search_edit.clear()
    assert dlg.block_list.count() == 2
    for idx in range(dlg.block_list.count()):
        item = dlg.block_list.item(idx)
        if item is not None and item.data(Qt.ItemDataRole.UserRole) == "legacy-app":
            dlg.block_list.setCurrentRow(idx)
            break
    qtbot.mouseClick(dlg.delete_block_button, Qt.MouseButton.LeftButton)

    assert window.pending.count() == 2
    assert window.store_button.text() == "Store  [2 pending]"

    # Lock & Wipe Now
    qtbot.mouseClick(dlg.lock_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: session.is_wiped, timeout=2000)
    assert dlg.block_list.count() == 0

    # Store staged edits/deletes
    qtbot.mouseClick(window.store_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: not window.is_busy and not window.pending.has_changes(), timeout=4000)

    stored = service.read_vault()
    try:
        assert "legacy-app" not in stored
        assert stored["db-prod"].attributes["host"].value.to_ephemeral_str() == "new.db.internal"
    finally:
        for blk in stored.values():
            blk.wipe()


def test_auto_wipe_countdown_triggers_scrub_and_session_wipe(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    initial = {
        "ephemeral-block": Block(
            name="ephemeral-block",
            attributes={
                "secret": Attribute(
                    name="secret",
                    attr_type=AttributeType.PASSWORD,
                    value=SecureBytes.from_str("short-lived-secret"),
                )
            },
        )
    }
    service = _make_initialized_service(vault_store, mock_fido2, initial)
    window = MainWindow(service, session_ttl_seconds=0.8, session_max_lifetime_seconds=5.0)
    qtbot.addWidget(window)
    window.show()

    qtbot.mouseClick(window.read_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_read_dialog is not None, timeout=4000)
    dlg = window.active_read_dialog
    session = window.active_session
    assert dlg is not None and session is not None
    assert "Auto-wipe in" in dlg.countdown_label.text()

    qtbot.waitUntil(lambda: session.is_wiped, timeout=4000)
    assert window.active_session is None
    assert dlg.search_edit.text() == ""
    assert dlg.block_list.count() == 0


def test_minimize_wipes_active_session(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    initial = {
        "min-block": Block(
            name="min-block",
            attributes={
                "pw": Attribute(
                    name="pw",
                    attr_type=AttributeType.PASSWORD,
                    value=SecureBytes.from_str("wipe-on-min"),
                )
            },
        )
    }
    service = _make_initialized_service(vault_store, mock_fido2, initial)
    window = MainWindow(service, session_ttl_seconds=30.0)
    qtbot.addWidget(window)
    window.show()

    qtbot.mouseClick(window.read_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: window.active_read_dialog is not None, timeout=4000)
    session = window.active_session
    assert session is not None
    assert not session.is_wiped

    window.setWindowState(Qt.WindowState.WindowMinimized)
    qtbot.waitUntil(lambda: session.is_wiped, timeout=2000)
    assert window.active_session is None


def test_secure_clipboard_auto_clear_and_external_overwrite(qtbot: QtBot) -> None:
    clipboard = QApplication.clipboard()
    assert clipboard is not None

    manager = SecureClipboardManager(ttl_seconds=0.2)
    manager.copy_secret("keyblock-copied-secret")
    assert clipboard.text() == "keyblock-copied-secret"

    qtbot.waitUntil(lambda: clipboard.text() == "", timeout=2000)
    assert not manager.has_owned_entry

    # External overwrite should NOT be cleared by KeyBlock
    manager2 = SecureClipboardManager(ttl_seconds=0.2)
    manager2.copy_secret("first-secret")
    clipboard.setText("external-app-content")
    qtbot.waitUntil(lambda: not manager2.has_owned_entry, timeout=2000)
    assert clipboard.text() == "external-app-content"


def test_attribute_value_widget_types_and_scrub(qtbot: QtBot) -> None:
    widget = AttributeValueWidget(AttributeType.PASSWORD)
    qtbot.addWidget(widget)
    widget.set_text("my-pass")
    assert widget.password_edit.echoMode() == QLineEdit.EchoMode.Password

    widget.reveal_button.setChecked(True)
    assert widget.password_edit.echoMode() == QLineEdit.EchoMode.Normal

    widget.set_attr_type(AttributeType.NUMBER)
    assert widget.text() == "my-pass"
    assert widget.validate("port") is not None
    widget.set_text("8443")
    assert widget.validate("port") is None

    widget.scrub()
    assert widget.text() == ""

    line = QLineEdit("sensitive-buffer")
    qtbot.addWidget(line)
    scrub_text_widget(line)
    assert line.text() == ""


def test_certificate_loader_and_session_cookie_editor(
    qtbot: QtBot,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pem_file = tmp_path / "cert.pem"
    pem_content = (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n"
        "-----END CERTIFICATE-----\n"
    )
    pem_file.write_text(pem_content, encoding="utf-8")

    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        staticmethod(lambda *_args, **_kwargs: (str(pem_file), "Certificate Files (*.pem)")),
    )

    cert_widget = AttributeValueWidget(AttributeType.CERTIFICATE)
    qtbot.addWidget(cert_widget)
    qtbot.mouseClick(cert_widget.load_cert_button, Qt.MouseButton.LeftButton)
    assert cert_widget.text() == pem_content

    cert_widget.set_attr_type(AttributeType.SESSION_COOKIE)
    assert cert_widget.text() == pem_content
    cert_widget.scrub()
    assert cert_widget.text() == ""


def test_read_dialog_countdown_colors_touch_and_clipboard(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    _make_initialized_service(vault_store, mock_fido2)
    clipboard = QApplication.clipboard()
    assert clipboard is not None

    block = Block(
        name="prod-db",
        attributes={
            "pw": Attribute(
                name="pw",
                attr_type=AttributeType.PASSWORD,
                value=SecureBytes.from_str("copy-me-secret"),
            )
        },
    )
    session = EphemeralVaultSession(
        {"prod-db": block},
        ttl_seconds=4.0,
        max_lifetime_seconds=30.0,
    )
    pending = PendingChangeSet()
    clip_mgr = SecureClipboardManager(ttl_seconds=0.2)

    dlg = ReadEditDialog(session, pending, clip_mgr)
    qtbot.addWidget(dlg)
    dlg.show()

    # <= 5s should start in red state
    assert dlg.countdown_label.objectName() == "CountdownRed"

    # Keystroke inside search_edit resets session inactivity timer via eventFilter
    before_touch = session.last_activity_at
    qtbot.keyClick(dlg.search_edit, Qt.Key.Key_P)
    assert session.last_activity_at >= before_touch
    dlg.search_edit.clear()

    # Copy button copies secret to clipboard and auto-clears after 0.2s
    row = dlg.attribute_rows[0]
    assert row.copy_button is not None
    qtbot.mouseClick(row.copy_button, Qt.MouseButton.LeftButton)
    assert clipboard.text() == "copy-me-secret"
    qtbot.waitUntil(lambda: clipboard.text() == "", timeout=2000)

    # Rejecting (Esc) wipes session and closes cleanly
    dlg.reject()
    assert session.is_wiped


def test_setup_and_store_error_preserves_pending(
    qtbot: QtBot,
    vault_store: VaultStore,
    mock_fido2: MockFido2Provider,
) -> None:
    cancel_fido2 = MockFido2Provider(
        master_secret=b"cancel-secret-012345678901234567",
        simulate_cancel=True,
    )
    bad_service = VaultService(vault_store, cancel_fido2)
    setup_win = SetupWindow(bad_service, restart_delay_ms=10)
    qtbot.addWidget(setup_win)
    setup_win.show()

    qtbot.mouseClick(setup_win.configure_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: setup_win.error_label.isVisible(), timeout=4000)
    assert setup_win.current_step == 1
    assert not bad_service.is_initialized()
    setup_win.close()

    # Now test Store failure keeping pending intact
    good_service = _make_initialized_service(vault_store, mock_fido2)
    failing_service = VaultService(vault_store, cancel_fido2)
    assert good_service.is_initialized()

    main_win = MainWindow(failing_service)
    qtbot.addWidget(main_win)
    main_win.show()
    main_win.pending.stage_upsert(
        Block(
            name="keep-pending",
            attributes={
                "k": Attribute(
                    name="k",
                    attr_type=AttributeType.STRING,
                    value=SecureBytes.from_str("v"),
                )
            },
        )
    )
    main_win.refresh_pending_ui()

    qtbot.mouseClick(main_win.store_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: not main_win.is_busy, timeout=4000)
    assert main_win.pending.has_changes()
    assert "Store failed" in main_win.toast_label.text()

