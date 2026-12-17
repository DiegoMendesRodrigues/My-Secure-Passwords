"""A terminal screen: it shows what a server sends and sends what is typed.

The escape sequences are interpreted by ``pyte`` (a VT100/xterm emulator);
this widget only paints the screen it keeps and turns keys into bytes.
"""

import pyte
from PySide6.QtCore import QPoint, QRect, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QFontMetrics,
    QGuiApplication,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPaintEvent,
    QResizeEvent,
    QWheelEvent,
)
from PySide6.QtWidgets import QWidget

BACKGROUND = QColor("#1e1e1e")
FOREGROUND = QColor("#d4d4d4")
SELECTION = QColor("#264f78")
CURSOR = QColor("#d4d4d4")
HISTORY = 3000
MIN_COLUMNS = 20
MIN_ROWS = 5

_ANSI = {
    "black": "#000000",
    "red": "#cd3131",
    "green": "#0dbc79",
    "brown": "#e5e510",
    "blue": "#2472c8",
    "magenta": "#bc3fbc",
    "cyan": "#11a8cd",
    "white": "#e5e5e5",
    "brightblack": "#666666",
    "brightred": "#f14c4c",
    "brightgreen": "#23d18b",
    "brightbrown": "#f5f543",
    "brightblue": "#3b8eea",
    "brightmagenta": "#d670d6",
    "brightcyan": "#29b8db",
    "brightwhite": "#ffffff",
}

_KEYS = {
    Qt.Key.Key_Return: b"\r",
    Qt.Key.Key_Enter: b"\r",
    Qt.Key.Key_Backspace: b"\x7f",
    Qt.Key.Key_Tab: b"\t",
    Qt.Key.Key_Backtab: b"\x1b[Z",
    Qt.Key.Key_Escape: b"\x1b",
    Qt.Key.Key_Up: b"\x1b[A",
    Qt.Key.Key_Down: b"\x1b[B",
    Qt.Key.Key_Right: b"\x1b[C",
    Qt.Key.Key_Left: b"\x1b[D",
    Qt.Key.Key_Home: b"\x1b[H",
    Qt.Key.Key_End: b"\x1b[F",
    Qt.Key.Key_PageUp: b"\x1b[5~",
    Qt.Key.Key_PageDown: b"\x1b[6~",
    Qt.Key.Key_Insert: b"\x1b[2~",
    Qt.Key.Key_Delete: b"\x1b[3~",
    Qt.Key.Key_F1: b"\x1bOP",
    Qt.Key.Key_F2: b"\x1bOQ",
    Qt.Key.Key_F3: b"\x1bOR",
    Qt.Key.Key_F4: b"\x1bOS",
    Qt.Key.Key_F5: b"\x1b[15~",
    Qt.Key.Key_F6: b"\x1b[17~",
    Qt.Key.Key_F7: b"\x1b[18~",
    Qt.Key.Key_F8: b"\x1b[19~",
    Qt.Key.Key_F9: b"\x1b[20~",
    Qt.Key.Key_F10: b"\x1b[21~",
    Qt.Key.Key_F11: b"\x1b[23~",
    Qt.Key.Key_F12: b"\x1b[24~",
}


def key_bytes(event: QKeyEvent) -> bytes:
    """Return what a key press sends to the server (empty for none)."""
    key = event.key()
    modifiers = event.modifiers()
    control = bool(modifiers & Qt.KeyboardModifier.ControlModifier)
    alt = bool(modifiers & Qt.KeyboardModifier.AltModifier)
    if key in _KEYS:
        data = _KEYS[key]
        return b"\x1b" + data if alt and key != Qt.Key.Key_Escape else data
    if control and Qt.Key.Key_A <= key <= Qt.Key.Key_Z:
        data = bytes([key - Qt.Key.Key_A + 1])
    elif control and key == Qt.Key.Key_Space:
        data = b"\x00"
    elif control and key == Qt.Key.Key_BracketLeft:
        data = b"\x1b"
    elif control and key == Qt.Key.Key_Backslash:
        data = b"\x1c"
    elif control and key == Qt.Key.Key_BracketRight:
        data = b"\x1d"
    else:
        text = event.text()
        if not text or text < " " or text == "\x7f":
            return b""
        data = text.encode("utf-8")
    return b"\x1b" + data if alt else data


class TerminalWidget(QWidget):
    """Paints a ``pyte`` screen and reports what the user types."""

    typed = Signal(bytes)
    resized = Signal(int, int)

    def __init__(
        self, columns: int = 100, rows: int = 30, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.screen = pyte.HistoryScreen(columns, rows, HISTORY, 0.5)
        self.screen.write_process_input = self._answer
        self._stream = pyte.ByteStream(self.screen)
        self._font = QFontDatabase.systemFont(
            QFontDatabase.SystemFont.FixedFont
        )
        self._font.setPointSize(11)
        self._font.setStyleHint(QFont.StyleHint.Monospace)
        self._bold = QFont(self._font)
        self._bold.setBold(True)
        metrics = QFontMetrics(self._font)
        self._cell_width = max(1, metrics.horizontalAdvance("M"))
        self._cell_height = max(1, metrics.height())
        self._ascent = metrics.ascent()
        self._anchor: QPoint | None = None
        self._selection: tuple[QPoint, QPoint] | None = None
        self._scrolled = False
        self._pending = False
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_InputMethodEnabled, False)
        self.setMinimumSize(
            MIN_COLUMNS * self._cell_width, MIN_ROWS * self._cell_height
        )
        self.setCursor(Qt.CursorShape.IBeamCursor)

    # What the widget knows about its size.
    def size_hint_for(self, columns: int, rows: int) -> tuple[int, int]:
        """Return the pixels a screen of this size needs."""
        return columns * self._cell_width, rows * self._cell_height

    @property
    def columns(self) -> int:
        return self.screen.columns

    @property
    def rows(self) -> int:
        return self.screen.lines

    def feed(self, data: bytes) -> None:
        """Show bytes that came from the server."""
        self._stream.feed(data)
        self._request_paint()

    def feed_text(self, text: str) -> None:
        """Show a message of the application, as if the server sent it."""
        self.feed(text.replace("\n", "\r\n").encode("utf-8"))

    def _answer(self, data: str) -> None:
        """Answer the questions a program asks the terminal."""
        self.typed.emit(data.encode("utf-8"))

    def _request_paint(self) -> None:
        if not self._pending:
            self._pending = True
            QTimer.singleShot(16, self._repaint)

    def _repaint(self) -> None:
        self._pending = False
        self.update()

    def selected_text(self) -> str:
        """Return the text selected with the mouse."""
        if self._selection is None:
            return ""
        first, last = sorted(
            self._selection, key=lambda point: (point.y(), point.x())
        )
        lines = []
        for row in range(first.y(), last.y() + 1):
            line = "".join(
                self.screen.buffer[row][column].data or " "
                for column in range(self.screen.columns)
            )
            start = first.x() if row == first.y() else 0
            end = last.x() + 1 if row == last.y() else len(line)
            lines.append(line[start:end].rstrip())
        return "\n".join(lines)

    def copy_selection(self) -> None:
        """Copy the selected text to the clipboard."""
        text = self.selected_text()
        if text:
            QGuiApplication.clipboard().setText(text)

    def paste(self) -> None:
        """Send the text of the clipboard as if it was typed."""
        text = QGuiApplication.clipboard().text()
        if text:
            self._to_bottom()
            self.typed.emit(
                text.replace("\r\n", "\r").replace("\n", "\r").encode()
            )

    # Events.
    def focusNextPrevChild(self, _next: bool) -> bool:
        """Keep Tab for the server."""
        return False

    def keyPressEvent(self, event: QKeyEvent) -> None:
        modifiers = event.modifiers()
        ctrl_shift = (
            Qt.KeyboardModifier.ControlModifier
            | Qt.KeyboardModifier.ShiftModifier
        )
        if modifiers & ctrl_shift == ctrl_shift:
            if event.key() == Qt.Key.Key_C:
                self.copy_selection()
                return
            if event.key() == Qt.Key.Key_V:
                self.paste()
                return
        if (
            event.key() == Qt.Key.Key_Insert
            and modifiers & Qt.KeyboardModifier.ShiftModifier
        ):
            self.paste()
            return
        data = key_bytes(event)
        if data:
            self._to_bottom()
            self._selection = None
            self.typed.emit(data)
            event.accept()
        else:
            super().keyPressEvent(event)

    def _to_bottom(self) -> None:
        while self._scrolled:
            self.screen.next_page()
            if self.screen.history.position >= self.screen.history.size:
                self._scrolled = False
        self.update()

    def wheelEvent(self, event: QWheelEvent) -> None:
        steps = event.angleDelta().y() // 120
        for _ in range(abs(steps)):
            if steps > 0:
                self.screen.prev_page()
                self._scrolled = True
            else:
                self.screen.next_page()
                if self.screen.history.position >= self.screen.history.size:
                    self._scrolled = False
        self.update()
        event.accept()

    def _cell(self, event: QMouseEvent) -> QPoint:
        point = event.position().toPoint()
        column = min(max(point.x() // self._cell_width, 0), self.columns - 1)
        row = min(max(point.y() // self._cell_height, 0), self.rows - 1)
        return QPoint(column, row)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._anchor = self._cell(event)
            self._selection = None
            self.update()
        elif event.button() == Qt.MouseButton.MiddleButton:
            self.paste()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._anchor is not None:
            self._selection = (self._anchor, self._cell(event))
            self.update()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        self._anchor = None

    def resizeEvent(self, event: QResizeEvent) -> None:
        columns = max(MIN_COLUMNS, self.width() // self._cell_width)
        rows = max(MIN_ROWS, self.height() // self._cell_height)
        if (columns, rows) != (self.columns, self.rows):
            self.screen.resize(rows, columns)
            self.resized.emit(columns, rows)
        super().resizeEvent(event)

    # Painting.
    @staticmethod
    def _color(name: str, default: QColor) -> QColor:
        if name == "default":
            return default
        if name in _ANSI:
            return QColor(_ANSI[name])
        if len(name) == 6:
            return QColor("#" + name)
        return default

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), BACKGROUND)
        painter.setFont(self._font)
        width, height = self._cell_width, self._cell_height
        buffer = self.screen.buffer
        selected = self._selected_cells()
        for row in range(self.rows):
            line = buffer[row]
            top = row * height
            for column in range(self.columns):
                char = line[column]
                foreground = self._color(char.fg, FOREGROUND)
                background = self._color(char.bg, BACKGROUND)
                if char.reverse:
                    foreground, background = background, foreground
                if (column, row) in selected:
                    background = SELECTION
                rect = QRect(column * width, top, width, height)
                if background != BACKGROUND:
                    painter.fillRect(rect, background)
                if char.data.strip():
                    painter.setPen(foreground)
                    painter.setFont(self._bold if char.bold else self._font)
                    painter.drawText(
                        rect.left(), top + self._ascent, char.data
                    )
        cursor = self.screen.cursor
        if not cursor.hidden and not self._scrolled and self.hasFocus():
            painter.fillRect(
                QRect(cursor.x * width, cursor.y * height, width, height),
                QColor(CURSOR.red(), CURSOR.green(), CURSOR.blue(), 150),
            )
        painter.end()

    def _selected_cells(self) -> set[tuple[int, int]]:
        if self._selection is None:
            return set()
        first, last = sorted(
            self._selection, key=lambda point: (point.y(), point.x())
        )
        cells = set()
        for row in range(first.y(), last.y() + 1):
            start = first.x() if row == first.y() else 0
            end = last.x() if row == last.y() else self.columns - 1
            cells.update((column, row) for column in range(start, end + 1))
        return cells
