"""Two-pane decrypted vault browser, editor, and auto-wipe dialog."""

from __future__ import annotations

import gc
from collections.abc import Callable

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QCloseEvent, QColor
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from keyblock.core.session import EphemeralVaultSession
from keyblock.gui.theme import (
    ACCENT_AMBER,
    ACCENT_EMERALD,
    ACCENT_RED,
    TEXT_PRIMARY,
    refresh_widget_style,
)
from keyblock.gui.widgets import (
    AttributeRowWidget,
    SecureClipboardManager,
    scrub_list_widget,
    scrub_widget_tree,
)
from keyblock.models import Attribute, Block, PendingChangeSet

_STATUS_TAG_LABELS: dict[str, str] = {
    "saved": "",
    "modified": "[Modified]",
    "new": "[Pending New]",
    "deleted": "[Marked Deleted]",
}

_STATUS_COLORS: dict[str, str] = {
    "saved": TEXT_PRIMARY,
    "modified": ACCENT_AMBER,
    "new": ACCENT_EMERALD,
    "deleted": ACCENT_RED,
}


class ReadEditDialog(QDialog):
    """Decrypted vault browser/editor (860x580) with live auto-wipe countdown."""

    pending_updated = Signal()
    session_wiped = Signal()

    def __init__(
        self,
        session: EphemeralVaultSession,
        pending: PendingChangeSet,
        clipboard_manager: SecureClipboardManager,
        *,
        on_wiped: Callable[[], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._session = session
        self._pending = pending
        self._clipboard_manager = clipboard_manager
        self._on_wiped = on_wiped
        self._wiped_done = False
        self._current_block_name: str | None = None
        self._rows: list[AttributeRowWidget] = []
        self._filter_installed = False

        self.setWindowTitle("KeyBlock — Decrypted Vault Session")
        self.setModal(True)
        self.resize(860, 580)
        self.setMinimumSize(760, 500)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(12)

        # Top security strip
        strip = QFrame(self)
        strip.setObjectName("SecurityStrip")
        strip_layout = QHBoxLayout(strip)
        strip_layout.setContentsMargins(14, 10, 14, 10)
        strip_layout.setSpacing(12)

        strip_title = QLabel("Ephemeral Vault Session", strip)
        strip_title.setObjectName("SectionTitle")

        self.countdown_label = QLabel(strip)
        self.countdown_label.setObjectName("CountdownNormal")

        self.lock_button = QPushButton("Lock & Wipe Now", strip)
        self.lock_button.setObjectName("DangerButton")
        self.lock_button.clicked.connect(self.wipe_and_close)

        strip_layout.addWidget(strip_title)
        strip_layout.addStretch(1)
        strip_layout.addWidget(self.countdown_label)
        strip_layout.addWidget(self.lock_button)
        root.addWidget(strip)

        # Main 2-pane split
        split_layout = QHBoxLayout()
        split_layout.setSpacing(12)

        # Left pane (260px)
        left_card = QFrame(self)
        left_card.setObjectName("Card")
        left_card.setFixedWidth(260)
        left_layout = QVBoxLayout(left_card)
        left_layout.setContentsMargins(12, 12, 12, 12)
        left_layout.setSpacing(10)

        self.search_edit = QLineEdit(left_card)
        self.search_edit.setPlaceholderText("Filter blocks...")
        self.search_edit.textChanged.connect(lambda _text: self.refresh_block_list())

        self.block_list = QListWidget(left_card)
        self.block_list.currentItemChanged.connect(self._on_block_selection_changed)

        self.delete_block_button = QPushButton("Delete Block", left_card)
        self.delete_block_button.setObjectName("DangerButton")
        self.delete_block_button.clicked.connect(self.delete_selected_block)

        left_layout.addWidget(self.search_edit)
        left_layout.addWidget(self.block_list, 1)
        left_layout.addWidget(self.delete_block_button)

        # Right pane (flexible)
        right_card = QFrame(self)
        right_card.setObjectName("Card")
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(16, 14, 16, 14)
        right_layout.setSpacing(10)

        header_row = QHBoxLayout()
        header_row.setSpacing(8)
        self.block_title_label = QLabel("No block selected", right_card)
        self.block_title_label.setObjectName("TitleLabel")

        self.status_badge = QLabel("", right_card)
        self.status_badge.setObjectName("TypeBadge")
        self.status_badge.setVisible(False)

        header_row.addWidget(self.block_title_label)
        header_row.addWidget(self.status_badge)
        header_row.addStretch(1)

        meta_row = QHBoxLayout()
        self.updated_at_label = QLabel("", right_card)
        self.updated_at_label.setObjectName("MutedLabel")

        self.add_attr_button = QPushButton("+ Add Attribute", right_card)
        self.add_attr_button.setObjectName("SmallIconButton")
        self.add_attr_button.clicked.connect(lambda: self.add_attribute_row())

        meta_row.addWidget(self.updated_at_label)
        meta_row.addStretch(1)
        meta_row.addWidget(self.add_attr_button)

        self.scroll_area = QScrollArea(right_card)
        self.scroll_area.setWidgetResizable(True)
        self.rows_container = QWidget(self.scroll_area)
        self.rows_layout = QVBoxLayout(self.rows_container)
        self.rows_layout.setContentsMargins(0, 0, 4, 0)
        self.rows_layout.setSpacing(10)
        self.rows_layout.addStretch(1)
        self.scroll_area.setWidget(self.rows_container)

        self.editor_status_label = QLabel("", right_card)
        self.editor_status_label.setObjectName("MutedLabel")
        self.editor_status_label.setWordWrap(True)

        bottom_row = QHBoxLayout()
        bottom_row.addWidget(self.editor_status_label, 1)
        self.apply_button = QPushButton("Apply Changes (Pending)", right_card)
        self.apply_button.setObjectName("SuccessButton")
        self.apply_button.clicked.connect(self.apply_current_block_changes)
        bottom_row.addWidget(self.apply_button)

        right_layout.addLayout(header_row)
        right_layout.addLayout(meta_row)
        right_layout.addWidget(self.scroll_area, 1)
        right_layout.addLayout(bottom_row)

        split_layout.addWidget(left_card)
        split_layout.addWidget(right_card, 1)
        root.addLayout(split_layout, 1)

        # Install application-level event filter to track user interaction inside dialog
        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)
            self._filter_installed = True

        # Countdown & expiration poll timer
        self._tick_timer = QTimer(self)
        self._tick_timer.setInterval(200)
        self._tick_timer.timeout.connect(self._on_tick)
        self._tick_timer.start()

        self._update_countdown()
        self.refresh_block_list(select_first=True)

    @property
    def attribute_rows(self) -> list[AttributeRowWidget]:
        """Return the currently displayed AttributeRowWidget instances."""
        return list(self._rows)

    def _on_tick(self) -> None:
        if self._wiped_done:
            return
        if self._session.is_expired():
            self.wipe_and_close()
            return
        self._update_countdown()

    def _update_countdown(self) -> None:
        remaining = self._session.remaining_seconds()
        self.countdown_label.setText(f"Auto-wipe in {remaining}s")
        if remaining <= 5:
            target_name = "CountdownRed"
        elif remaining <= 15:
            target_name = "CountdownAmber"
        else:
            target_name = "CountdownNormal"

        if self.countdown_label.objectName() != target_name:
            self.countdown_label.setObjectName(target_name)
            refresh_widget_style(self.countdown_label)

    def refresh_block_list(
        self,
        *,
        select_name: str | None = None,
        select_first: bool = False,
    ) -> None:
        """Rebuild the left block list from EphemeralVaultSession.merged_view."""
        if self._wiped_done or self._session.is_wiped:
            return

        target_selection = select_name or self._current_block_name
        query = self.search_edit.text().strip().lower()
        merged = self._session.merged_view(self._pending)

        self.block_list.blockSignals(True)
        self.block_list.clear()

        selected_row = -1
        for name in sorted(merged.keys(), key=str.lower):
            if query and query not in name.lower():
                continue
            _block, status = merged[name]
            tag = _STATUS_TAG_LABELS.get(status, "")
            label = f"{name}  {tag}".strip()
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, name)
            item.setForeground(QColor(_STATUS_COLORS.get(status, TEXT_PRIMARY)))
            self.block_list.addItem(item)
            if name == target_selection:
                selected_row = self.block_list.count() - 1

        if selected_row == -1 and select_first and self.block_list.count() > 0:
            selected_row = 0

        if selected_row >= 0:
            self.block_list.setCurrentRow(selected_row)
        self.block_list.blockSignals(False)

        current_item = self.block_list.currentItem()
        if current_item is not None:
            name = current_item.data(Qt.ItemDataRole.UserRole)
            self._load_block(str(name))
        else:
            self._clear_editor_pane()

    def _on_block_selection_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if self._wiped_done or current is None:
            if current is None:
                self._clear_editor_pane()
            return
        name = current.data(Qt.ItemDataRole.UserRole)
        self._load_block(str(name))

    def _clear_attribute_rows(self) -> None:
        for row in self._rows:
            row.scrub()
            self.rows_layout.removeWidget(row)
            row.deleteLater()
        self._rows.clear()

    def _clear_editor_pane(self) -> None:
        self._current_block_name = None
        self._clear_attribute_rows()
        self.block_title_label.setText("No block selected")
        self.status_badge.setVisible(False)
        self.updated_at_label.setText("")
        self.add_attr_button.setEnabled(False)
        self.apply_button.setEnabled(False)
        self.delete_block_button.setEnabled(False)

    def _load_block(self, block_name: str) -> None:
        if self._wiped_done or self._session.is_wiped:
            return
        merged = self._session.merged_view(self._pending)
        if block_name not in merged:
            self._clear_editor_pane()
            return

        block, status = merged[block_name]
        self._current_block_name = block_name
        self._clear_attribute_rows()

        self.block_title_label.setText(block_name)
        tag = _STATUS_TAG_LABELS.get(status, "")
        if tag:
            self.status_badge.setText(tag.strip("[]"))
            self.status_badge.setVisible(True)
        else:
            self.status_badge.setVisible(False)

        self.delete_block_button.setEnabled(status != "deleted")
        if block is None or status == "deleted":
            self.updated_at_label.setText("Marked for deletion on Store")
            self.add_attr_button.setEnabled(False)
            self.apply_button.setEnabled(False)
            self.editor_status_label.setObjectName("ErrorLabel")
            self.editor_status_label.setText(
                "This block is marked for deletion — press Store on main screen to commit."
            )
            refresh_widget_style(self.editor_status_label)
            return

        self.updated_at_label.setText(f"Updated: {block.updated_at}")
        self.add_attr_button.setEnabled(True)
        self.apply_button.setEnabled(True)
        self.editor_status_label.setObjectName("MutedLabel")
        self.editor_status_label.setText("")
        refresh_widget_style(self.editor_status_label)

        for attr in block.attributes.values():
            self.add_attribute_row(
                name=attr.name,
                attr_type=attr.attr_type,
                value=attr.value.to_ephemeral_str(),
            )

    def add_attribute_row(
        self,
        *,
        name: str = "",
        attr_type: object = None,
        value: str = "",
    ) -> AttributeRowWidget:
        """Add an attribute row to the right-hand editor pane."""
        kwargs: dict[str, object] = {
            "name": name,
            "value": value,
            "clipboard_manager": self._clipboard_manager,
            "parent": self.rows_container,
        }
        if attr_type is not None:
            kwargs["attr_type"] = attr_type
        row = AttributeRowWidget(**kwargs)  # type: ignore[arg-type]
        row.delete_requested.connect(self.remove_attribute_row)
        insert_idx = max(0, self.rows_layout.count() - 1)
        self.rows_layout.insertWidget(insert_idx, row)
        self._rows.append(row)
        return row

    def remove_attribute_row(self, row: AttributeRowWidget) -> None:
        """Scrub and remove an attribute row from the current block editor."""
        if row in self._rows:
            self._rows.remove(row)
            row.scrub()
            self.rows_layout.removeWidget(row)
            row.deleteLater()

    def apply_current_block_changes(self) -> None:
        """Validate edited rows and stage the block as a pending upsert."""
        if self._wiped_done or self._current_block_name is None:
            return

        seen_names: set[str] = set()
        for row in self._rows:
            err = row.validate()
            if err is not None:
                self.editor_status_label.setObjectName("ErrorLabel")
                self.editor_status_label.setText(err)
                refresh_widget_style(self.editor_status_label)
                return
            attr_name = row.attribute_name()
            if attr_name in seen_names:
                self.editor_status_label.setObjectName("ErrorLabel")
                self.editor_status_label.setText(f"Duplicate attribute name: '{attr_name}'.")
                refresh_widget_style(self.editor_status_label)
                return
            seen_names.add(attr_name)

        attrs: dict[str, Attribute] = {}
        try:
            for row in self._rows:
                attr = row.to_attribute()
                attrs[attr.name] = attr
            updated = Block(name=self._current_block_name, attributes=attrs)
        except Exception as exc:  # noqa: BLE001
            for attr in attrs.values():
                attr.wipe()
            attrs.clear()
            self.editor_status_label.setObjectName("ErrorLabel")
            self.editor_status_label.setText(str(exc))
            refresh_widget_style(self.editor_status_label)
            return

        self._pending.stage_upsert(updated)
        self.pending_updated.emit()
        self.refresh_block_list(select_name=self._current_block_name)
        self.editor_status_label.setObjectName("ToastSuccess")
        self.editor_status_label.setText(
            "Changes staged — press Store on main screen to encrypt & save."
        )
        refresh_widget_style(self.editor_status_label)

    def delete_selected_block(self) -> None:
        """Stage deletion of the currently selected block in PendingChangeSet."""
        if self._wiped_done or self._current_block_name is None:
            return
        name = self._current_block_name
        self._pending.stage_delete(name)
        self.pending_updated.emit()
        self.refresh_block_list(select_name=name)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Reset session inactivity timer on user keystrokes, clicks, or scroll inside dialog."""
        if (
            not self._wiped_done
            and event.type()
            in (
                QEvent.Type.KeyPress,
                QEvent.Type.MouseButtonPress,
                QEvent.Type.Wheel,
            )
            and isinstance(watched, QWidget)
            and (watched is self or self.isAncestorOf(watched))
        ):
            self._session.touch()
            self._update_countdown()
        return super().eventFilter(watched, event)

    def changeEvent(self, event: QEvent) -> None:
        """Immediately wipe session and scrub widgets when minimized."""
        if (
            event.type() == QEvent.Type.WindowStateChange
            and bool(self.windowState() & Qt.WindowState.WindowMinimized)
        ):
            self.wipe_and_close()
        super().changeEvent(event)

    def wipe_and_close(self) -> None:
        """Idempotently wipe session, scrub all widgets, clear owned clipboard, and close."""
        if self._wiped_done:
            return
        self._wiped_done = True
        self._tick_timer.stop()

        if self._filter_installed:
            app = QApplication.instance()
            if app is not None:
                app.removeEventFilter(self)
            self._filter_installed = False

        self._clear_attribute_rows()
        scrub_widget_tree(self)
        scrub_list_widget(self.block_list)
        self._session.wipe()
        self._clipboard_manager.clear_if_owned()
        gc.collect()

        self.session_wiped.emit()
        if self._on_wiped is not None:
            self._on_wiped()
        self.accept()

    def reject(self) -> None:
        """Ensure Esc wipes everything before dismissing."""
        self.wipe_and_close()
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Ensure window close triggers full wipe."""
        self.wipe_and_close()
        super().closeEvent(event)
