"""Reusable secure Qt widgets, clipboard timer, and scrubbing helpers."""

from __future__ import annotations

import hashlib
from decimal import Decimal, InvalidOperation
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from keyblock.config import CLIPBOARD_TTL_SECONDS
from keyblock.models import Attribute, AttributeType
from keyblock.security.memory import SecureBytes

_ATTR_TYPES_ORDER: tuple[AttributeType, ...] = (
    AttributeType.STRING,
    AttributeType.NUMBER,
    AttributeType.PASSWORD,
    AttributeType.CERTIFICATE,
    AttributeType.SESSION_COOKIE,
)


def scrub_text_widget(widget: QLineEdit | QPlainTextEdit | QTextEdit | None) -> None:
    """Overwrite a Qt text widget with zeroes before clearing its displayed buffer."""
    if widget is None:
        return
    if isinstance(widget, QLineEdit):
        text = widget.text()
        if text:
            widget.setText("0" * len(text))
        widget.clear()
    elif isinstance(widget, (QPlainTextEdit, QTextEdit)):
        text = widget.toPlainText()
        if text:
            widget.setPlainText("0" * len(text))
        widget.clear()


def scrub_list_widget(widget: QListWidget | None) -> None:
    """Remove all items from a QListWidget."""
    if widget is None:
        return
    widget.clear()


def scrub_widget_tree(root: QWidget | None) -> None:
    """Scrub all descendant text editors and list widgets inside a root widget."""
    if root is None:
        return
    for line_edit in root.findChildren(QLineEdit):
        scrub_text_widget(line_edit)
    for plain_edit in root.findChildren(QPlainTextEdit):
        scrub_text_widget(plain_edit)
    for text_edit in root.findChildren(QTextEdit):
        scrub_text_widget(text_edit)
    for list_widget in root.findChildren(QListWidget):
        scrub_list_widget(list_widget)


class SecureClipboardManager(QObject):
    """Copies secret values to the system clipboard with SHA-256-guarded auto-clear."""

    cleared = Signal()

    def __init__(
        self,
        ttl_seconds: float = CLIPBOARD_TTL_SECONDS,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self.ttl_seconds = float(ttl_seconds)
        self._last_digest: str | None = None
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.clear_if_owned)

    @staticmethod
    def _digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    @property
    def has_owned_entry(self) -> bool:
        """Return True if an active KeyBlock clipboard digest is currently tracked."""
        return self._last_digest is not None

    def copy_secret(self, text: str) -> None:
        """Copy text to the clipboard and schedule auto-clear after ttl_seconds."""
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        self._last_digest = self._digest(text)
        clipboard.setText(text)
        self._timer.start(max(1, int(round(self.ttl_seconds * 1000))))

    def clear_if_owned(self) -> bool:
        """Clear clipboard only if its current content still hashes to KeyBlock's copy."""
        self._timer.stop()
        expected = self._last_digest
        if expected is None:
            return False
        self._last_digest = None

        clipboard = QApplication.clipboard()
        if clipboard is None:
            return False

        current = clipboard.text()
        if self._digest(current) == expected:
            clipboard.setText("")
            clipboard.clear()
            self.cleared.emit()
            return True
        return False


class AttributeValueWidget(QWidget):
    """Type-aware editor widget supporting all 5 KeyBlock AttributeType variants."""

    value_changed = Signal()

    def __init__(
        self,
        attr_type: AttributeType = AttributeType.STRING,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._attr_type = attr_type

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        self._stack = QStackedWidget(self)
        layout.addWidget(self._stack)

        # Page 0: string
        self.string_edit = QLineEdit(self)
        self.string_edit.setPlaceholderText("Enter text value...")
        self.string_edit.textChanged.connect(self._emit_value_changed)
        self._stack.addWidget(self.string_edit)

        # Page 1: number
        self.number_edit = QLineEdit(self)
        self.number_edit.setPlaceholderText("Enter numeric value (e.g. 42 or 3.14)")
        self.number_edit.textChanged.connect(self._emit_value_changed)
        self._stack.addWidget(self.number_edit)

        # Page 2: password (masked + eye reveal toggle)
        pw_container = QWidget(self)
        pw_layout = QHBoxLayout(pw_container)
        pw_layout.setContentsMargins(0, 0, 0, 0)
        pw_layout.setSpacing(6)
        self.password_edit = QLineEdit(pw_container)
        self.password_edit.setObjectName("MonoEditor")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Enter password...")
        self.password_edit.textChanged.connect(self._emit_value_changed)

        self.reveal_button = QPushButton("Show", pw_container)
        self.reveal_button.setObjectName("SmallIconButton")
        self.reveal_button.setCheckable(True)
        self.reveal_button.setFixedWidth(60)
        self.reveal_button.toggled.connect(self._on_reveal_toggled)

        pw_layout.addWidget(self.password_edit, 1)
        pw_layout.addWidget(self.reveal_button)
        self._stack.addWidget(pw_container)

        # Page 3: certificate (multiline + Load .pem/.crt... button)
        cert_container = QWidget(self)
        cert_layout = QVBoxLayout(cert_container)
        cert_layout.setContentsMargins(0, 0, 0, 0)
        cert_layout.setSpacing(6)
        self.certificate_edit = QPlainTextEdit(cert_container)
        self.certificate_edit.setObjectName("MonoEditor")
        self.certificate_edit.setPlaceholderText("-----BEGIN CERTIFICATE-----")
        self.certificate_edit.setFixedHeight(78)
        self.certificate_edit.textChanged.connect(self._emit_value_changed)

        cert_btn_row = QHBoxLayout()
        cert_btn_row.setContentsMargins(0, 0, 0, 0)
        self.load_cert_button = QPushButton("Load .pem/.crt...", cert_container)
        self.load_cert_button.setObjectName("SmallIconButton")
        self.load_cert_button.clicked.connect(self._load_certificate_file)
        cert_btn_row.addWidget(self.load_cert_button)
        cert_btn_row.addStretch(1)

        cert_layout.addWidget(self.certificate_edit)
        cert_layout.addLayout(cert_btn_row)
        self._stack.addWidget(cert_container)

        # Page 4: session_cookie (monospace multiline editor)
        self.cookie_edit = QPlainTextEdit(self)
        self.cookie_edit.setObjectName("MonoEditor")
        self.cookie_edit.setPlaceholderText("Enter session cookie or token...")
        self.cookie_edit.setFixedHeight(78)
        self.cookie_edit.textChanged.connect(self._emit_value_changed)
        self._stack.addWidget(self.cookie_edit)

        self._apply_type_index(attr_type, transfer_text=False)

    def _emit_value_changed(self, *_args: object) -> None:
        self.value_changed.emit()

    def _on_reveal_toggled(self, checked: bool) -> None:
        self.password_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        self.reveal_button.setText("Hide" if checked else "Show")

    def _load_certificate_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Certificate File",
            "",
            "Certificate Files (*.pem *.crt *.cer *.key);;All Files (*)",
        )
        if not file_path:
            return
        content = Path(file_path).read_text(encoding="utf-8")
        self.certificate_edit.setPlainText(content)

    def _editor_for_type(
        self, attr_type: AttributeType
    ) -> QLineEdit | QPlainTextEdit:
        mapping: dict[AttributeType, QLineEdit | QPlainTextEdit] = {
            AttributeType.STRING: self.string_edit,
            AttributeType.NUMBER: self.number_edit,
            AttributeType.PASSWORD: self.password_edit,
            AttributeType.CERTIFICATE: self.certificate_edit,
            AttributeType.SESSION_COOKIE: self.cookie_edit,
        }
        return mapping[attr_type]

    def _apply_type_index(
        self, attr_type: AttributeType, *, transfer_text: bool = True
    ) -> None:
        old_editor = self._editor_for_type(self._attr_type)
        current_text = self.text() if transfer_text else ""

        self._attr_type = attr_type
        self._stack.setCurrentIndex(_ATTR_TYPES_ORDER.index(attr_type))

        if transfer_text:
            new_editor = self._editor_for_type(attr_type)
            if new_editor is not old_editor:
                scrub_text_widget(old_editor)
                self.set_text(current_text)

    def attr_type(self) -> AttributeType:
        """Return the currently selected AttributeType."""
        return self._attr_type

    def set_attr_type(self, attr_type: AttributeType) -> None:
        """Switch the active editor to the requested AttributeType."""
        if attr_type == self._attr_type:
            return
        self._apply_type_index(attr_type, transfer_text=True)

    def text(self) -> str:
        """Return the current raw text value from the active editor."""
        editor = self._editor_for_type(self._attr_type)
        if isinstance(editor, QLineEdit):
            return editor.text()
        return editor.toPlainText()

    def set_text(self, value: str) -> None:
        """Populate the active editor with the provided text."""
        editor = self._editor_for_type(self._attr_type)
        if isinstance(editor, QLineEdit):
            editor.setText(value)
        else:
            editor.setPlainText(value)

    def set_revealed(self, revealed: bool) -> None:
        """Toggle password reveal state."""
        self.reveal_button.setChecked(revealed)

    def set_read_only(self, read_only: bool) -> None:
        """Enable or disable editing on child input controls."""
        for editor in (
            self.string_edit,
            self.number_edit,
            self.password_edit,
            self.certificate_edit,
            self.cookie_edit,
        ):
            editor.setReadOnly(read_only)
        self.load_cert_button.setEnabled(not read_only)

    def validate(self, attr_name: str = "Attribute") -> str | None:
        """Validate the current editor content for the active AttributeType."""
        if self._attr_type is AttributeType.NUMBER:
            raw = self.text().strip()
            if not raw:
                return f"'{attr_name}' requires a valid numeric value."
            try:
                dec = Decimal(raw)
            except InvalidOperation:
                return f"'{attr_name}' must be a valid decimal number."
            if not dec.is_finite():
                return f"'{attr_name}' must be a finite number."
        return None

    def scrub(self) -> None:
        """Overwrite and clear every text editor inside this widget."""
        self.reveal_button.setChecked(False)
        for editor in (
            self.string_edit,
            self.number_edit,
            self.password_edit,
            self.certificate_edit,
            self.cookie_edit,
        ):
            scrub_text_widget(editor)


class AttributeRowWidget(QFrame):
    """Single editable attribute row: name, type selector, value editor, actions."""

    delete_requested = Signal(object)
    changed = Signal()

    def __init__(
        self,
        *,
        name: str = "",
        attr_type: AttributeType = AttributeType.STRING,
        value: str = "",
        clipboard_manager: SecureClipboardManager | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("AttributeCard")
        self._clipboard_manager = clipboard_manager

        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 10, 12, 10)
        outer.setSpacing(8)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)

        self.name_edit = QLineEdit(self)
        self.name_edit.setPlaceholderText("Attribute name (e.g. api_key)")
        self.name_edit.setText(name)
        self.name_edit.textChanged.connect(self._emit_changed)

        self.type_combo = QComboBox(self)
        for item in _ATTR_TYPES_ORDER:
            self.type_combo.addItem(item.value, item)
        idx = _ATTR_TYPES_ORDER.index(attr_type)
        self.type_combo.setCurrentIndex(idx)
        self.type_combo.currentIndexChanged.connect(self._on_type_changed)

        top_row.addWidget(self.name_edit, 2)
        top_row.addWidget(self.type_combo, 1)

        self.copy_button: QPushButton | None = None
        if clipboard_manager is not None:
            self.copy_button = QPushButton("Copy", self)
            self.copy_button.setObjectName("SmallIconButton")
            self.copy_button.setToolTip("Copy value to clipboard (auto-clears)")
            self.copy_button.clicked.connect(self._on_copy_clicked)
            top_row.addWidget(self.copy_button)

        self.delete_button = QPushButton("✕", self)
        self.delete_button.setObjectName("SmallIconButton")
        self.delete_button.setFixedWidth(34)
        self.delete_button.setToolTip("Remove attribute")
        self.delete_button.clicked.connect(lambda: self.delete_requested.emit(self))
        top_row.addWidget(self.delete_button)

        self.value_widget = AttributeValueWidget(attr_type=attr_type, parent=self)
        if value:
            self.value_widget.set_text(value)
        self.value_widget.value_changed.connect(self.changed.emit)

        outer.addLayout(top_row)
        outer.addWidget(self.value_widget)

    def _emit_changed(self, *_args: object) -> None:
        self.changed.emit()

    def _on_type_changed(self, index: int) -> None:
        raw = self.type_combo.itemData(index, Qt.ItemDataRole.UserRole)
        if raw is None:
            return
        attr_type = raw if isinstance(raw, AttributeType) else AttributeType(str(raw))
        self.value_widget.set_attr_type(attr_type)
        self.changed.emit()

    def _on_copy_clicked(self) -> None:
        if self._clipboard_manager is not None:
            self._clipboard_manager.copy_secret(self.value_widget.text())

    def attribute_name(self) -> str:
        """Return the trimmed attribute name."""
        return self.name_edit.text().strip()

    def attr_type(self) -> AttributeType:
        """Return the currently selected AttributeType."""
        return self.value_widget.attr_type()

    def validate(self) -> str | None:
        """Validate name and typed value; returns an error string or None."""
        name = self.attribute_name()
        if not name:
            return "Every attribute row must have a non-empty name."
        return self.value_widget.validate(name)

    def to_attribute(self) -> Attribute:
        """Build an Attribute model backed by SecureBytes."""
        err = self.validate()
        if err is not None:
            raise ValueError(err)
        secret = SecureBytes.from_str(self.value_widget.text())
        try:
            return Attribute(
                name=self.attribute_name(),
                attr_type=self.attr_type(),
                value=secret,
            )
        except Exception:
            secret.wipe()
            raise

    def set_read_only(self, read_only: bool) -> None:
        """Toggle read-only state across row controls."""
        self.name_edit.setReadOnly(read_only)
        self.type_combo.setEnabled(not read_only)
        self.delete_button.setEnabled(not read_only)
        self.value_widget.set_read_only(read_only)

    def scrub(self) -> None:
        """Scrub all text inputs inside this attribute row."""
        scrub_text_widget(self.name_edit)
        self.value_widget.scrub()
