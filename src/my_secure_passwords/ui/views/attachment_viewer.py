"""Window that shows an attached file without leaving the application.

Shows pictures (JPG, PNG, GIF, TIFF), PDF, Word (.docx), Excel (.xlsx),
PowerPoint (.pptx), OpenDocument text (.odt), Markdown, CSV and plain text.
The window can go full screen, where the document can be zoomed.
"""

from PySide6.QtCore import QBuffer, QByteArray, QEvent, QIODevice, Qt, QUrl
from PySide6.QtGui import QImage, QImageReader, QKeyEvent, QPixmap
from PySide6.QtPdf import QPdfDocument
from PySide6.QtPdfWidgets import QPdfView
from PySide6.QtWidgets import (
    QAbstractItemView,
    QAbstractScrollArea,
    QApplication,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.core import document_preview as docs

MAX_TEXT_BYTES = 1024 * 1024
ZOOM_STEPS = (25, 50, 75, 100, 125, 150, 200, 300, 400)
BASE_FONT_PT = 10.0
MAX_PICTURE_WIDTH = 800
_PACKAGES = ("docx", "pptx", "odt", "xlsx", "pdf")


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


def can_preview(data: bytes, name: str = "") -> bool:
    """Tell whether the viewer can show the file.

    The name tells the kind when it has a known extension; otherwise the
    content decides: a picture or text.
    """
    kind = docs.kind_of(name)
    if kind in _PACKAGES:
        return docs.looks_valid(kind, data)
    if kind in ("csv", "markdown", "text"):
        return preview_text(data) is not None or kind == "csv"
    return preview_text(data) is not None or is_image(data)


def _next_zoom(current: int, direction: int) -> int:
    """Return the zoom step after (+1) or before (-1) the current one."""
    if direction > 0:
        return next((z for z in ZOOM_STEPS if z > current), ZOOM_STEPS[-1])
    smaller = (z for z in reversed(ZOOM_STEPS) if z < current)
    return next(smaller, ZOOM_STEPS[0])


def _font_style(percent: int) -> str:
    return f"font-size: {BASE_FONT_PT * percent / 100:.2f}pt;"


# Views: each one can be zoomed and says which scroll areas to watch for
# Ctrl + wheel.


class _TextView(QTextEdit):
    """Read-only formatted text; pictures come only from the document."""

    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setAcceptRichText(False)
        self._html = ""
        self._sources: dict[str, QImage] = {}
        self._percent = 100

    def loadResource(self, kind: int, name: QUrl):  # noqa: N802
        """Never read files or the network: only what the document holds."""
        return None

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        """Leave Ctrl + plus/minus/0 to the window, which zooms by steps."""
        ctrl = event.modifiers() & Qt.KeyboardModifier.ControlModifier
        if ctrl and event.key() in (
            Qt.Key.Key_Plus,
            Qt.Key.Key_Equal,
            Qt.Key.Key_Minus,
            Qt.Key.Key_0,
        ):
            event.ignore()
            return
        super().keyPressEvent(event)

    def show_html(self, html: str, images: dict[str, bytes]) -> None:
        self._html = html
        self._sources = {
            name: image
            for name, content in images.items()
            if not (image := QImage.fromData(content)).isNull()
        }
        self._render()

    def show_plain(self, text: str) -> None:
        self.setPlainText(text)

    def show_markdown(self, text: str) -> None:
        self.document().setMarkdown(text)

    def _render(self) -> None:
        scale = self._percent / 100
        for name, image in self._sources.items():
            width = min(image.width(), MAX_PICTURE_WIDTH)
            shown = image.scaledToWidth(
                max(1, round(width * scale)),
                Qt.TransformationMode.SmoothTransformation,
            )
            self.document().addResource(
                int(self.document().ResourceType.ImageResource),
                QUrl(name),
                shown,
            )
        bar = self.verticalScrollBar()
        ratio = bar.value() / bar.maximum() if bar.maximum() else 0.0
        self.setHtml(self._html)
        bar.setValue(round(ratio * bar.maximum()))

    def set_zoom(self, percent: int) -> None:
        self._percent = percent
        self.setStyleSheet(_font_style(percent))
        if self._sources:
            self._render()

    def scroll_areas(self) -> list[QAbstractScrollArea]:
        return [self]


class _SheetView(QTabWidget):
    """One table per sheet; a note says when rows were left out."""

    def __init__(self, sheets: list[docs.Sheet], note) -> None:
        super().__init__()
        self._tables: list[QTableWidget] = []
        self.setDocumentMode(True)
        for sheet in sheets:
            holder = QWidget()
            layout = QVBoxLayout(holder)
            layout.setContentsMargins(0, 0, 0, 0)
            table = self._table(sheet)
            layout.addWidget(table)
            if sheet.truncated:
                label = QLabel(note(docs.MAX_ROWS, docs.MAX_COLUMNS))
                label.setWordWrap(True)
                layout.addWidget(label)
            self.addTab(holder, sheet.name or "")
            self._tables.append(table)
        self.tabBar().setVisible(len(sheets) > 1)

    @staticmethod
    def _table(sheet: docs.Sheet) -> QTableWidget:
        columns = max((len(row) for row in sheet.rows), default=0)
        table = QTableWidget(len(sheet.rows), columns)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        for y, row in enumerate(sheet.rows):
            for x, value in enumerate(row):
                table.setItem(y, x, QTableWidgetItem(value))
        table.resizeColumnsToContents()
        table.resizeRowsToContents()
        return table

    def set_zoom(self, percent: int) -> None:
        for table in self._tables:
            table.setStyleSheet(_font_style(percent))
            table.resizeColumnsToContents()
            table.resizeRowsToContents()

    def scroll_areas(self) -> list[QAbstractScrollArea]:
        return list(self._tables)


class _PictureView(QScrollArea):
    """One or more pictures (a TIFF can have many pages), at any size."""

    def __init__(self, pixmaps: list[QPixmap]) -> None:
        super().__init__()
        self._pixmaps = pixmaps
        self._labels = []
        holder = QWidget()
        layout = QVBoxLayout(holder)
        for pixmap in pixmaps:
            label = QLabel()
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            label.setPixmap(pixmap)
            layout.addWidget(label)
            self._labels.append(label)
        self.setWidget(holder)
        self.setWidgetResizable(True)

    def set_zoom(self, percent: int) -> None:
        for label, pixmap in zip(self._labels, self._pixmaps, strict=True):
            if percent == 100:
                label.setPixmap(pixmap)
                continue
            label.setPixmap(
                pixmap.scaled(
                    round(pixmap.width() * percent / 100),
                    round(pixmap.height() * percent / 100),
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )

    def scroll_areas(self) -> list[QAbstractScrollArea]:
        return [self]


class _PdfView(QPdfView):
    """A PDF; 100 % is the width of the window."""

    def __init__(self, data: bytes) -> None:
        super().__init__()
        self._buffer = QBuffer(self)
        self._buffer.setData(QByteArray(data))
        self._buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        self._document = QPdfDocument(self)
        self._document.load(self._buffer)
        self.ok = self._document.status() == QPdfDocument.Status.Ready
        self.setDocument(self._document)
        self.setPageMode(QPdfView.PageMode.MultiPage)
        self.setZoomMode(QPdfView.ZoomMode.FitToWidth)

    def set_zoom(self, percent: int) -> None:
        if percent == 100 or self._document.pageCount() == 0:
            self.setZoomMode(QPdfView.ZoomMode.FitToWidth)
            return
        width = self._document.pagePointSize(0).width() or 595.0
        dpi = self.logicalDpiX() or 96
        fit = max(1, self.viewport().width() - 24) / (width * dpi / 72)
        self.setZoomMode(QPdfView.ZoomMode.Custom)
        self.setZoomFactor(fit * percent / 100)

    def scroll_areas(self) -> list[QAbstractScrollArea]:
        return [self]


# The window


class AttachmentViewer(QDialog):
    """Show an attached file; say so when there is no preview."""

    def __init__(
        self, name: str, data: bytes, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(name)
        self.resize(640, 480)
        self._zoom = 100
        self._view = None
        self.kind = "none"
        layout = QVBoxLayout(self)

        bar = QHBoxLayout()
        bar.addStretch(1)
        self.zoom_out_button = self._button("−", self.tr("Zoom out"))
        self.zoom_label = QLabel("100%")
        self.zoom_label.setMinimumWidth(48)
        self.zoom_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.zoom_in_button = self._button("+", self.tr("Zoom in"))
        self.zoom_reset_button = self._button("100%", self.tr("Back to 100%"))
        self.zoom_out_button.clicked.connect(lambda: self._step(-1))
        self.zoom_in_button.clicked.connect(lambda: self._step(1))
        self.zoom_reset_button.clicked.connect(lambda: self.set_zoom(100))
        self._zoom_widgets = [
            self.zoom_out_button,
            self.zoom_label,
            self.zoom_in_button,
            self.zoom_reset_button,
        ]
        for widget in self._zoom_widgets:
            bar.addWidget(widget)
            widget.setVisible(False)
        self.full_screen_button = self._button(
            self.tr("Full screen"), self.tr("Show the document full screen")
        )
        self.full_screen_button.clicked.connect(self.toggle_full_screen)
        bar.addWidget(self.full_screen_button)
        layout.addLayout(bar)

        self._build(name, data, layout)
        if self._view is None:
            self.full_screen_button.setVisible(False)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setText(self.tr("Close"))
        close.setProperty("tall", True)
        layout.addWidget(buttons)

    def _button(self, text: str, tip: str) -> QPushButton:
        button = QPushButton(text)
        button.setToolTip(tip)
        button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        return button

    # Content

    def _build(self, name: str, data: bytes, layout: QVBoxLayout) -> None:
        kind = docs.kind_of(name)
        view = None
        try:
            view = self._make_view(kind, data)
        except docs.PreviewError:
            view = None
        if view is None:
            self.kind = "none"
            note = QLabel(self.tr("This file cannot be shown here."))
            note.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(note)
            return
        self._view = view
        layout.addWidget(view)
        for area in view.scroll_areas():
            area.viewport().installEventFilter(self)

    def _make_view(self, kind: str | None, data: bytes):
        if kind in _PACKAGES and not docs.looks_valid(kind, data):
            return None
        if kind in ("docx", "pptx", "odt"):
            converted = {
                "docx": docs.docx_to_html,
                "odt": docs.odt_to_html,
                "pptx": lambda d: docs.pptx_to_html(
                    d, lambda n: self.tr("Slide {0}").format(n)
                ),
            }[kind](data)
            view = _TextView()
            view.show_html(converted.html, converted.images)
            self.kind = "document"
            return view
        if kind == "xlsx":
            self.kind = "sheet"
            return _SheetView(docs.xlsx_sheets(data), self._truncated_note)
        if kind == "csv":
            sheet = docs.csv_sheet(data)
            self.kind = "sheet"
            return _SheetView([sheet], self._truncated_note)
        if kind == "pdf":
            view = _PdfView(data)
            if view.ok:
                self.kind = "pdf"
                return view
            return None
        if kind == "markdown":
            text = preview_text(data)
            if text is None:
                return None
            view = _TextView()
            view.show_markdown(text)
            self.kind = "markdown"
            return view
        pixmaps = self._pictures(data)
        if pixmaps:
            self.kind = "image"
            return _PictureView(pixmaps)
        text = preview_text(data)
        if text is not None:
            view = _TextView()
            view.show_plain(text)
            self.kind = "text"
            return view
        return None

    def _truncated_note(self, rows: int, columns: int) -> str:
        return self.tr(
            "Only the first {0} rows and {1} columns are shown."
        ).format(rows, columns)

    @staticmethod
    def _pictures(data: bytes) -> list[QPixmap]:
        """Read every page of a picture (a TIFF may have several)."""
        buffer = QBuffer()
        buffer.setData(QByteArray(data))
        buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        reader = QImageReader(buffer)
        pixmaps = []
        while len(pixmaps) < 200:
            image = reader.read()
            if image.isNull():
                break
            pixmaps.append(QPixmap.fromImage(image))
        # The reader must go before the buffer it reads from: which of the
        # two Python frees first changes with the version, and a reader that
        # outlives its device crashed Qt (Python 3.12 on Linux).
        del reader
        buffer.close()
        return pixmaps

    # Full screen and zoom

    def toggle_full_screen(self) -> None:
        """Switch between the window and the whole screen."""
        full = not self.isFullScreen()
        if full:
            self.showFullScreen()
            self.full_screen_button.setText(self.tr("Exit full screen"))
            self.full_screen_button.setToolTip(self.tr("Back to the window"))
        else:
            self.set_zoom(100)
            self.showNormal()
            self.full_screen_button.setText(self.tr("Full screen"))
            self.full_screen_button.setToolTip(
                self.tr("Show the document full screen")
            )
        for widget in self._zoom_widgets:
            widget.setVisible(full)

    def set_zoom(self, percent: int) -> None:
        """Zoom the document (only available in full screen)."""
        if self._view is None:
            return
        self._zoom = max(ZOOM_STEPS[0], min(ZOOM_STEPS[-1], percent))
        self.zoom_label.setText(f"{self._zoom}%")
        self._view.set_zoom(self._zoom)

    def _step(self, direction: int) -> None:
        self.set_zoom(_next_zoom(self._zoom, direction))

    def eventFilter(self, watched, event) -> bool:  # noqa: N802
        """Ctrl + wheel zooms in full screen."""
        if (
            event.type() == QEvent.Type.Wheel
            and self.isFullScreen()
            and QApplication.keyboardModifiers()
            & Qt.KeyboardModifier.ControlModifier
        ):
            delta = event.angleDelta().y()
            if delta:
                self._step(1 if delta > 0 else -1)
            return True
        return super().eventFilter(watched, event)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        """F11 toggles full screen; Ctrl + plus/minus/0 zoom in it."""
        key = event.key()
        ctrl = event.modifiers() & Qt.KeyboardModifier.ControlModifier
        if self._view is not None and key == Qt.Key.Key_F11:
            self.toggle_full_screen()
        elif (
            self.isFullScreen()
            and ctrl
            and key
            in (
                Qt.Key.Key_Plus,
                Qt.Key.Key_Equal,
            )
        ):
            self._step(1)
        elif self.isFullScreen() and ctrl and key == Qt.Key.Key_Minus:
            self._step(-1)
        elif self.isFullScreen() and ctrl and key == Qt.Key.Key_0:
            self.set_zoom(100)
        else:
            super().keyPressEvent(event)

    def reject(self) -> None:
        """Esc leaves full screen first; another one closes the window."""
        if self.isFullScreen():
            self.toggle_full_screen()
            return
        super().reject()
