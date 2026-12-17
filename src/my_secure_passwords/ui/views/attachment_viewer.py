"""Window that shows an attached file without leaving the application."""

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QImageReader, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

MAX_TEXT_BYTES = 1024 * 1024


def preview_text(data: bytes) -> str | None:
    """Return the file as text, or None when it is not (short) text."""
    if len(data) > MAX_TEXT_BYTES or b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def is_image(data: bytes) -> bool:
    """Tell whether the data is a picture that Qt can show."""
    buffer = QBuffer()
    buffer.setData(QByteArray(data))
    buffer.open(QIODevice.OpenModeFlag.ReadOnly)
    return QImageReader(buffer).canRead()


def can_preview(data: bytes) -> bool:
    """Tell whether the viewer can show the file: a picture or text."""
    return preview_text(data) is not None or is_image(data)


class AttachmentViewer(QDialog):
    """Show an image or a text file; say so when there is no preview."""

    def __init__(
        self, name: str, data: bytes, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(name)
        self.resize(640, 480)
        layout = QVBoxLayout(self)
        pixmap = QPixmap()
        text = preview_text(data)
        self.kind = "none"
        if pixmap.loadFromData(data) and not pixmap.isNull():
            self.kind = "image"
            label = QLabel()
            label.setPixmap(pixmap)
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            area = QScrollArea()
            area.setWidget(label)
            area.setWidgetResizable(True)
            layout.addWidget(area)
        elif text is not None:
            self.kind = "text"
            view = QPlainTextEdit(text)
            view.setReadOnly(True)
            layout.addWidget(view)
        else:
            note = QLabel(self.tr("This file cannot be shown here."))
            note.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setText(self.tr("Close"))
        close.setProperty("tall", True)
        layout.addWidget(buttons)
