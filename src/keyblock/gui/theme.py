"""Modern dark-slate QSS theme, palette constants, and icon helpers for KeyBlock."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QApplication, QWidget

BG_WINDOW = "#0F1419"
BG_SURFACE = "#18202A"
BORDER_SURFACE = "#263241"
BG_INPUT = "#111820"
BORDER_INPUT = "#2D3B4D"

TEXT_PRIMARY = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"

ACCENT_BLUE = "#3B82F6"
ACCENT_BLUE_HOVER = "#2563EB"
ACCENT_EMERALD = "#10B981"
ACCENT_EMERALD_HOVER = "#059669"
ACCENT_AMBER = "#F59E0B"
ACCENT_AMBER_HOVER = "#D97706"
ACCENT_RED = "#EF4444"
ACCENT_RED_HOVER = "#DC2626"

FONT_FAMILY_SANS = "Segoe UI"
FONT_FAMILY_MONO = "Cascadia Mono, Consolas, monospace"

DARK_STYLESHEET = f"""
QWidget {{
    background-color: {BG_WINDOW};
    color: {TEXT_PRIMARY};
    font-family: "{FONT_FAMILY_SANS}";
    font-size: 14px;
}}

QMainWindow, QDialog {{
    background-color: {BG_WINDOW};
    color: {TEXT_PRIMARY};
}}

QFrame#Card, QWidget#Card {{
    background-color: {BG_SURFACE};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 12px;
}}

QFrame#SecurityStrip {{
    background-color: {BG_SURFACE};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 10px;
}}

QFrame#AttributeCard {{
    background-color: {BG_SURFACE};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 10px;
}}

QLabel {{
    background-color: transparent;
    color: {TEXT_PRIMARY};
}}

QLabel#TitleLabel {{
    font-size: 20px;
    font-weight: 700;
    color: {TEXT_PRIMARY};
}}

QLabel#SectionTitle {{
    font-size: 15px;
    font-weight: 600;
    color: {TEXT_PRIMARY};
}}

QLabel#MutedLabel {{
    font-size: 12px;
    color: {TEXT_SECONDARY};
}}

QLabel#ErrorLabel {{
    font-size: 12px;
    color: {ACCENT_RED};
    font-weight: 600;
}}

QLabel#ToastLabel {{
    font-size: 12px;
    color: {TEXT_SECONDARY};
}}

QLabel#ToastSuccess {{
    font-size: 12px;
    color: {ACCENT_EMERALD};
    font-weight: 600;
}}

QLabel#ToastError {{
    font-size: 12px;
    color: {ACCENT_RED};
    font-weight: 600;
}}

QLabel#StatusPill {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 12px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 600;
    color: {ACCENT_EMERALD};
}}

QLabel#StatusPillActive {{
    background-color: {BG_INPUT};
    border: 1px solid {ACCENT_AMBER};
    border-radius: 12px;
    padding: 4px 12px;
    font-size: 12px;
    font-weight: 600;
    color: {ACCENT_AMBER};
}}

QLabel#CountdownNormal {{
    font-size: 13px;
    font-weight: 700;
    color: {TEXT_PRIMARY};
    padding: 4px 10px;
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 8px;
}}

QLabel#CountdownAmber {{
    font-size: 13px;
    font-weight: 700;
    color: {ACCENT_AMBER};
    padding: 4px 10px;
    background-color: {BG_INPUT};
    border: 1px solid {ACCENT_AMBER};
    border-radius: 8px;
}}

QLabel#CountdownRed {{
    font-size: 13px;
    font-weight: 700;
    color: {ACCENT_RED};
    padding: 4px 10px;
    background-color: {BG_INPUT};
    border: 1px solid {ACCENT_RED};
    border-radius: 8px;
}}

QLabel#TypeBadge {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_INPUT};
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
    color: {TEXT_SECONDARY};
}}

QLabel#StepBadgePending {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
    color: {TEXT_SECONDARY};
}}

QLabel#StepBadgeActive {{
    background-color: {BG_INPUT};
    border: 1px solid {ACCENT_BLUE};
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
    font-weight: 600;
    color: {TEXT_PRIMARY};
}}

QLabel#StepBadgeDone {{
    background-color: {BG_INPUT};
    border: 1px solid {ACCENT_EMERALD};
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
    font-weight: 600;
    color: {ACCENT_EMERALD};
}}

QLineEdit, QPlainTextEdit, QComboBox {{
    background-color: {BG_INPUT};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER_INPUT};
    border-radius: 8px;
    padding: 7px 10px;
    selection-background-color: {ACCENT_BLUE};
    selection-color: {TEXT_PRIMARY};
}}

QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{
    border: 1px solid {ACCENT_BLUE};
}}

QLineEdit:disabled, QPlainTextEdit:disabled, QComboBox:disabled {{
    color: {TEXT_SECONDARY};
    border-color: {BORDER_SURFACE};
}}

QPlainTextEdit#MonoEditor, QLineEdit#MonoEditor {{
    font-family: {FONT_FAMILY_MONO};
    font-size: 13px;
}}

QComboBox::drop-down {{
    border: none;
    width: 24px;
}}

QComboBox QAbstractItemView {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER_SURFACE};
    selection-background-color: {ACCENT_BLUE};
}}

QListWidget {{
    background-color: {BG_INPUT};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 8px;
    padding: 4px;
    outline: none;
}}

QListWidget::item {{
    padding: 8px 10px;
    border-radius: 6px;
    margin: 1px 0px;
}}

QListWidget::item:selected {{
    background-color: {ACCENT_BLUE};
    color: {TEXT_PRIMARY};
}}

QListWidget::item:hover:!selected {{
    background-color: {BG_SURFACE};
}}

QScrollArea {{
    background-color: transparent;
    border: none;
}}

QScrollArea > QWidget > QWidget {{
    background-color: transparent;
}}

QPushButton {{
    background-color: {BG_SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER_INPUT};
    border-radius: 8px;
    padding: 8px 14px;
    font-weight: 600;
}}

QPushButton:hover {{
    border-color: {ACCENT_BLUE};
    background-color: {BORDER_SURFACE};
}}

QPushButton:disabled {{
    color: {TEXT_SECONDARY};
    border-color: {BORDER_SURFACE};
    background-color: {BG_INPUT};
}}

QPushButton#PrimaryReadButton {{
    background-color: {ACCENT_BLUE};
    border: 1px solid {ACCENT_BLUE};
    color: {TEXT_PRIMARY};
    font-size: 15px;
    font-weight: 700;
    padding: 12px 18px;
    border-radius: 10px;
}}

QPushButton#PrimaryReadButton:hover {{
    background-color: {ACCENT_BLUE_HOVER};
    border-color: {ACCENT_BLUE_HOVER};
}}

QPushButton#PrimaryCreateButton {{
    background-color: {ACCENT_EMERALD};
    border: 1px solid {ACCENT_EMERALD};
    color: {TEXT_PRIMARY};
    font-size: 15px;
    font-weight: 700;
    padding: 12px 18px;
    border-radius: 10px;
}}

QPushButton#PrimaryCreateButton:hover {{
    background-color: {ACCENT_EMERALD_HOVER};
    border-color: {ACCENT_EMERALD_HOVER};
}}

QPushButton#PrimaryStoreButton {{
    background-color: {BG_SURFACE};
    border: 1px solid {ACCENT_AMBER};
    color: {TEXT_PRIMARY};
    font-size: 15px;
    font-weight: 700;
    padding: 12px 18px;
    border-radius: 10px;
}}

QPushButton#PrimaryStoreButton:hover {{
    background-color: {ACCENT_AMBER};
    border-color: {ACCENT_AMBER};
    color: {BG_WINDOW};
}}

QPushButton#PrimaryStoreButton[pending="true"] {{
    background-color: {ACCENT_AMBER};
    border: 1px solid {ACCENT_AMBER};
    color: {BG_WINDOW};
}}

QPushButton#PrimaryStoreButton[pending="true"]:hover {{
    background-color: {ACCENT_AMBER_HOVER};
    border-color: {ACCENT_AMBER_HOVER};
}}

QPushButton#AccentButton {{
    background-color: {ACCENT_BLUE};
    border: 1px solid {ACCENT_BLUE};
    color: {TEXT_PRIMARY};
    padding: 8px 16px;
}}

QPushButton#AccentButton:hover {{
    background-color: {ACCENT_BLUE_HOVER};
    border-color: {ACCENT_BLUE_HOVER};
}}

QPushButton#SuccessButton {{
    background-color: {ACCENT_EMERALD};
    border: 1px solid {ACCENT_EMERALD};
    color: {TEXT_PRIMARY};
    padding: 8px 16px;
}}

QPushButton#SuccessButton:hover {{
    background-color: {ACCENT_EMERALD_HOVER};
    border-color: {ACCENT_EMERALD_HOVER};
}}

QPushButton#DangerButton {{
    background-color: {ACCENT_RED};
    border: 1px solid {ACCENT_RED};
    color: {TEXT_PRIMARY};
    padding: 8px 14px;
}}

QPushButton#DangerButton:hover {{
    background-color: {ACCENT_RED_HOVER};
    border-color: {ACCENT_RED_HOVER};
}}

QPushButton#SmallIconButton {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_INPUT};
    color: {TEXT_SECONDARY};
    padding: 5px 10px;
    font-size: 12px;
    border-radius: 6px;
}}

QPushButton#SmallIconButton:hover {{
    color: {TEXT_PRIMARY};
    border-color: {ACCENT_BLUE};
}}

QPushButton#LinkButton {{
    background-color: transparent;
    border: none;
    color: {TEXT_SECONDARY};
    font-size: 12px;
    font-weight: 500;
    padding: 2px 4px;
    text-decoration: underline;
}}

QPushButton#LinkButton:hover {{
    color: {ACCENT_RED};
    background-color: transparent;
}}

QProgressBar {{
    background-color: {BG_INPUT};
    border: 1px solid {BORDER_SURFACE};
    border-radius: 6px;
    height: 10px;
    text-align: center;
}}

QProgressBar::chunk {{
    background-color: {ACCENT_BLUE};
    border-radius: 5px;
}}

QScrollBar:vertical {{
    background: {BG_WINDOW};
    width: 8px;
    border-radius: 4px;
}}

QScrollBar::handle:vertical {{
    background: {BORDER_INPUT};
    border-radius: 4px;
    min-height: 24px;
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
"""


def apply_theme(app: QApplication) -> None:
    """Apply the dark slate KeyBlock stylesheet and typography to the QApplication."""
    app.setFont(QFont(FONT_FAMILY_SANS, 10))
    app.setStyleSheet(DARK_STYLESHEET)


def refresh_widget_style(widget: QWidget) -> None:
    """Force Qt to re-evaluate dynamic QSS properties on a widget."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def center_on_screen(widget: QWidget) -> None:
    """Center a top-level window on the primary screen geometry."""
    screen = widget.screen() or QApplication.primaryScreen()
    if screen is None:
        return
    geo = screen.availableGeometry()
    frame = widget.frameGeometry()
    frame.moveCenter(geo.center())
    widget.move(frame.topLeft())


def create_app_icon() -> QIcon:
    """Create a crisp programmatic KeyBlock vault shield/lock icon."""
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    painter.setBrush(QColor(BG_SURFACE))
    painter.setPen(QPen(QColor(ACCENT_BLUE), 3))
    painter.drawRoundedRect(4, 4, 56, 56, 14, 14)

    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(QPen(QColor(TEXT_PRIMARY), 4))
    painter.drawArc(22, 16, 20, 18, 0, 180 * 16)

    painter.setBrush(QColor(ACCENT_BLUE))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(18, 28, 28, 20, 5, 5)

    painter.setBrush(QColor(BG_WINDOW))
    painter.drawEllipse(29, 35, 6, 6)
    painter.end()

    return QIcon(pixmap)
