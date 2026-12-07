"""Modal dialog for creating and staging a new named attribute block."""

from __future__ import annotations

import gc

from PySide6.QtCore import Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from keyblock.gui.widgets import AttributeRowWidget, scrub_text_widget
from keyblock.models import MAX_BLOCK_NAME_LENGTH, Attribute, Block, PendingChangeSet


class CreateBlockDialog(QDialog):
    """Modal dialog (680x540) to define a Block and stage it into PendingChangeSet."""

    block_staged = Signal(str)

    def __init__(
        self,
        pending: PendingChangeSet,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.pending = pending
        self._rows: list[AttributeRowWidget] = []
        self._scrubbed = False

        self.setWindowTitle("KeyBlock — Create Block")
        self.setModal(True)
        self.resize(680, 540)
        self.setMinimumSize(620, 480)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(14)

        # Top section: Block identifier
        id_card = QFrame(self)
        id_card.setObjectName("Card")
        id_layout = QVBoxLayout(id_card)
        id_layout.setContentsMargins(16, 14, 16, 14)
        id_layout.setSpacing(6)

        id_label = QLabel("Block Identifier (Unique Key)", id_card)
        id_label.setObjectName("SectionTitle")

        self.block_name_edit = QLineEdit(id_card)
        self.block_name_edit.setPlaceholderText("e.g. prod-aws, github-token, tls-cert")
        self.block_name_edit.setMaxLength(MAX_BLOCK_NAME_LENGTH)

        helper_note = QLabel(
            "If this identifier already exists in the vault, storing will overwrite it.",
            id_card,
        )
        helper_note.setObjectName("MutedLabel")
        helper_note.setWordWrap(True)

        id_layout.addWidget(id_label)
        id_layout.addWidget(self.block_name_edit)
        id_layout.addWidget(helper_note)

        # Middle section: Dynamic attribute rows
        attr_header = QHBoxLayout()
        attr_title = QLabel("Attributes", self)
        attr_title.setObjectName("SectionTitle")
        self.add_attribute_button = QPushButton("+ Add Attribute", self)
        self.add_attribute_button.setObjectName("SmallIconButton")
        self.add_attribute_button.clicked.connect(lambda: self.add_attribute_row())
        attr_header.addWidget(attr_title)
        attr_header.addStretch(1)
        attr_header.addWidget(self.add_attribute_button)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.rows_container = QWidget(self.scroll_area)
        self.rows_layout = QVBoxLayout(self.rows_container)
        self.rows_layout.setContentsMargins(0, 0, 4, 0)
        self.rows_layout.setSpacing(10)
        self.rows_layout.addStretch(1)
        self.scroll_area.setWidget(self.rows_container)

        self.error_label = QLabel(self)
        self.error_label.setObjectName("ErrorLabel")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)

        # Bottom action bar
        action_bar = QHBoxLayout()
        action_bar.addStretch(1)
        self.cancel_button = QPushButton("Cancel", self)
        self.cancel_button.clicked.connect(self.reject)
        self.ok_button = QPushButton("OK", self)
        self.ok_button.setObjectName("SuccessButton")
        self.ok_button.setDefault(True)
        self.ok_button.clicked.connect(self.accept_and_stage)
        action_bar.addWidget(self.cancel_button)
        action_bar.addWidget(self.ok_button)

        root.addWidget(id_card)
        root.addLayout(attr_header)
        root.addWidget(self.scroll_area, 1)
        root.addWidget(self.error_label)
        root.addLayout(action_bar)

        self.add_attribute_row()

    @property
    def attribute_rows(self) -> list[AttributeRowWidget]:
        """Return the current list of AttributeRowWidget instances."""
        return list(self._rows)

    def add_attribute_row(self) -> AttributeRowWidget:
        """Append a new AttributeRowWidget to the scrollable list."""
        row = AttributeRowWidget(parent=self.rows_container)
        row.delete_requested.connect(self.remove_attribute_row)
        insert_idx = max(0, self.rows_layout.count() - 1)
        self.rows_layout.insertWidget(insert_idx, row)
        self._rows.append(row)
        return row

    def remove_attribute_row(self, row: AttributeRowWidget) -> None:
        """Scrub and remove an AttributeRowWidget from the dialog."""
        if row in self._rows:
            self._rows.remove(row)
            row.scrub()
            self.rows_layout.removeWidget(row)
            row.deleteLater()

    def _show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(True)

    def accept_and_stage(self) -> None:
        """Validate inputs, stage block into PendingChangeSet, scrub widgets, and accept."""
        self.error_label.setVisible(False)
        block_name = self.block_name_edit.text().strip()
        if not (1 <= len(block_name) <= MAX_BLOCK_NAME_LENGTH):
            self._show_error(
                f"Block identifier must be between 1 and {MAX_BLOCK_NAME_LENGTH} characters."
            )
            return

        seen_names: set[str] = set()
        for row in self._rows:
            err = row.validate()
            if err is not None:
                self._show_error(err)
                return
            attr_name = row.attribute_name()
            if attr_name in seen_names:
                self._show_error(f"Duplicate attribute name: '{attr_name}'.")
                return
            seen_names.add(attr_name)

        attrs: dict[str, Attribute] = {}
        try:
            for row in self._rows:
                attr = row.to_attribute()
                attrs[attr.name] = attr
            block = Block(name=block_name, attributes=attrs)
        except Exception as exc:  # noqa: BLE001 - clean validation error display
            for attr in attrs.values():
                attr.wipe()
            attrs.clear()
            self._show_error(str(exc))
            return

        self.pending.stage_upsert(block)
        self.block_staged.emit(block_name)
        self.scrub()
        self.accept()

    def scrub(self) -> None:
        """Overwrite and clear every text input inside the dialog."""
        if self._scrubbed:
            return
        self._scrubbed = True
        scrub_text_widget(self.block_name_edit)
        for row in self._rows:
            row.scrub()
        self.error_label.clear()
        gc.collect()

    def reject(self) -> None:
        """Scrub all widgets before dismissing on Cancel / Esc."""
        self.scrub()
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Scrub all widgets on window close."""
        self.scrub()
        super().closeEvent(event)
