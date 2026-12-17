"""Tests of the terminal widget: the screen, the keys and the clipboard.

The clipboard is replaced by a fake, so the real one is never touched.
"""

import pytest
from PySide6.QtCore import QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QKeyEvent, QMouseEvent, QWheelEvent

from my_secure_passwords.ui.components import terminal
from my_secure_passwords.ui.components.terminal import (
    MIN_COLUMNS,
    MIN_ROWS,
    TerminalWidget,
    key_bytes,
)

NONE = Qt.KeyboardModifier.NoModifier
CTRL = Qt.KeyboardModifier.ControlModifier
SHIFT = Qt.KeyboardModifier.ShiftModifier
ALT = Qt.KeyboardModifier.AltModifier
CTRL_SHIFT = CTRL | SHIFT


class _FakeBoard:
    """Stand-in for the system clipboard, which is never touched."""

    def __init__(self) -> None:
        self.value = ""

    def setText(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value


class _FakeApplication:
    board = None

    @classmethod
    def clipboard(cls):
        return cls.board


@pytest.fixture
def board(monkeypatch) -> _FakeBoard:
    """Route the widget's clipboard to a fake, and return it."""
    fake = _FakeBoard()
    _FakeApplication.board = fake
    monkeypatch.setattr(terminal, "QGuiApplication", _FakeApplication)
    return fake


@pytest.fixture
def widget(qtbot, board) -> TerminalWidget:
    shown = TerminalWidget(100, 30)
    qtbot.addWidget(shown)
    return shown


@pytest.fixture
def typed(widget) -> list[bytes]:
    """Record what the widget sends to the server."""
    sent: list[bytes] = []
    widget.typed.connect(sent.append)
    return sent


def _key(key, modifiers=NONE, text: str = "") -> QKeyEvent:
    return QKeyEvent(QEvent.Type.KeyPress, key, modifiers, text)


def _lines(widget: TerminalWidget) -> list[str]:
    return [line.rstrip() for line in widget.screen.display]


def _cell_point(widget: TerminalWidget, column: int, row: int) -> QPointF:
    """Return a point inside the cell (column, row), in widget pixels."""
    return QPointF(
        column * widget._cell_width + 1, row * widget._cell_height + 1
    )


def _mouse(kind: QEvent.Type, point: QPointF) -> QMouseEvent:
    return QMouseEvent(
        kind,
        point,
        point,
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.LeftButton,
        NONE,
    )


def _select(widget, start: tuple[int, int], end: tuple[int, int]) -> None:
    """Select text with the mouse, from one cell to another."""
    first = _cell_point(widget, *start)
    last = _cell_point(widget, *end)
    widget.mousePressEvent(_mouse(QEvent.Type.MouseButtonPress, first))
    widget.mouseMoveEvent(_mouse(QEvent.Type.MouseMove, last))
    widget.mouseReleaseEvent(_mouse(QEvent.Type.MouseButtonRelease, last))


# Showing text and escape sequences


def test_text_from_the_server_is_shown_on_the_screen(widget):
    widget.feed(b"hello\r\nworld")
    lines = _lines(widget)
    assert lines[0] == "hello"
    assert lines[1] == "world"


def test_feed_text_turns_newlines_into_line_breaks(widget):
    widget.feed_text("first\nsecond")
    lines = _lines(widget)
    assert lines[0] == "first"
    assert lines[1] == "second"


def test_utf8_text_is_shown_as_is(widget):
    widget.feed("ação\r\n".encode())
    assert _lines(widget)[0] == "ação"


def test_ansi_colors_are_kept_on_the_cells(widget):
    widget.feed(b"\x1b[31mred\x1b[0m plain")
    first = widget.screen.buffer[0][0]
    assert first.data == "r"
    assert first.fg == "red"
    assert widget.screen.buffer[0][4].fg == "default"
    assert _lines(widget)[0] == "red plain"


def test_cursor_movement_sequence_moves_the_cursor(widget):
    widget.feed(b"\x1b[3;5H")
    assert widget.screen.cursor.y == 2
    assert widget.screen.cursor.x == 4


def test_clear_screen_sequence_empties_the_screen(widget):
    widget.feed(b"some text\r\nmore text")
    widget.feed(b"\x1b[2J")
    assert "".join(_lines(widget)) == ""


def test_device_status_answer_goes_back_to_the_server(widget, typed):
    widget.feed(b"\x1b[6n")
    assert typed == [b"\x1b[1;1R"]


# key_bytes


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (Qt.Key.Key_Up, b"\x1b[A"),
        (Qt.Key.Key_Down, b"\x1b[B"),
        (Qt.Key.Key_Right, b"\x1b[C"),
        (Qt.Key.Key_Left, b"\x1b[D"),
        (Qt.Key.Key_Return, b"\r"),
        (Qt.Key.Key_Enter, b"\r"),
        (Qt.Key.Key_Backspace, b"\x7f"),
        (Qt.Key.Key_Tab, b"\t"),
        (Qt.Key.Key_Backtab, b"\x1b[Z"),
        (Qt.Key.Key_Escape, b"\x1b"),
        (Qt.Key.Key_Home, b"\x1b[H"),
        (Qt.Key.Key_End, b"\x1b[F"),
        (Qt.Key.Key_Delete, b"\x1b[3~"),
        (Qt.Key.Key_Insert, b"\x1b[2~"),
        (Qt.Key.Key_PageUp, b"\x1b[5~"),
        (Qt.Key.Key_PageDown, b"\x1b[6~"),
    ],
)
def test_editing_and_arrow_keys_send_their_sequences(key, expected):
    assert key_bytes(_key(key)) == expected


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (Qt.Key.Key_F1, b"\x1bOP"),
        (Qt.Key.Key_F2, b"\x1bOQ"),
        (Qt.Key.Key_F3, b"\x1bOR"),
        (Qt.Key.Key_F4, b"\x1bOS"),
        (Qt.Key.Key_F5, b"\x1b[15~"),
        (Qt.Key.Key_F6, b"\x1b[17~"),
        (Qt.Key.Key_F7, b"\x1b[18~"),
        (Qt.Key.Key_F8, b"\x1b[19~"),
        (Qt.Key.Key_F9, b"\x1b[20~"),
        (Qt.Key.Key_F10, b"\x1b[21~"),
        (Qt.Key.Key_F11, b"\x1b[23~"),
        (Qt.Key.Key_F12, b"\x1b[24~"),
    ],
)
def test_function_keys_send_their_sequences(key, expected):
    assert key_bytes(_key(key)) == expected


@pytest.mark.parametrize("offset", range(26))
def test_ctrl_letters_send_the_control_codes(offset):
    key = Qt.Key.Key_A + offset
    assert key_bytes(_key(key, CTRL)) == bytes([offset + 1])


def test_ctrl_c_is_the_interrupt_code():
    assert key_bytes(_key(Qt.Key.Key_C, CTRL, "\x03")) == b"\x03"


def test_alt_letter_sends_escape_then_the_letter():
    assert key_bytes(_key(Qt.Key.Key_X, ALT, "x")) == b"\x1bx"


def test_alt_arrow_sends_escape_then_the_sequence():
    assert key_bytes(_key(Qt.Key.Key_Up, ALT)) == b"\x1b\x1b[A"


def test_accented_letters_are_sent_as_utf8():
    event = _key(Qt.Key.Key_Eacute, NONE, "é")
    assert key_bytes(event) == "é".encode()


def test_plain_letter_is_its_own_text():
    assert key_bytes(_key(Qt.Key.Key_A, NONE, "a")) == b"a"


@pytest.mark.parametrize(
    "key", [Qt.Key.Key_Shift, Qt.Key.Key_Control, Qt.Key.Key_Alt]
)
def test_keys_without_text_send_nothing(key):
    assert key_bytes(_key(key)) == b""


def test_control_space_sends_nul():
    assert key_bytes(_key(Qt.Key.Key_Space, CTRL, " ")) == b"\x00"


# Keys, selection and the clipboard


def test_typing_sends_the_key_to_the_server(widget, typed):
    widget.keyPressEvent(_key(Qt.Key.Key_Q, NONE, "q"))
    assert typed == [b"q"]


def test_tab_is_sent_to_the_server_and_keeps_the_focus(widget, typed):
    assert widget.focusNextPrevChild(True) is False
    assert widget.focusNextPrevChild(False) is False
    widget.keyPressEvent(_key(Qt.Key.Key_Tab, NONE, "\t"))
    assert typed == [b"\t"]


def test_selected_text_of_several_lines(widget):
    widget.feed(b"alpha beta\r\ngamma delta\r\n")
    _select(widget, (6, 0), (4, 1))
    assert widget.selected_text() == "beta\ngamma"


def test_selected_text_of_one_line(widget):
    widget.feed(b"alpha beta\r\n")
    _select(widget, (0, 0), (4, 0))
    assert widget.selected_text() == "alpha"


def test_nothing_is_selected_at_first(widget):
    widget.feed(b"text")
    assert widget.selected_text() == ""


def test_ctrl_shift_c_copies_the_selection_and_sends_nothing(
    widget, typed, board
):
    widget.feed(b"alpha beta\r\ngamma delta\r\n")
    _select(widget, (6, 0), (4, 1))
    widget.keyPressEvent(_key(Qt.Key.Key_C, CTRL_SHIFT, "C"))
    assert board.text() == "beta\ngamma"
    assert typed == []


def test_ctrl_shift_v_pastes_as_if_typed(widget, typed, board):
    board.setText("one\r\ntwo\nthree")
    widget.keyPressEvent(_key(Qt.Key.Key_V, CTRL_SHIFT, "V"))
    assert typed == [b"one\rtwo\rthree"]


def test_shift_insert_pastes_as_if_typed(widget, typed, board):
    board.setText("ls -la\n")
    widget.keyPressEvent(_key(Qt.Key.Key_Insert, SHIFT))
    assert typed == [b"ls -la\r"]


def test_paste_with_empty_clipboard_sends_nothing(widget, typed, board):
    board.setText("")
    widget.keyPressEvent(_key(Qt.Key.Key_V, CTRL_SHIFT, "V"))
    assert typed == []


# Size


def test_resize_emits_the_new_size_and_resizes_the_screen(qtbot, widget):
    widget.show()
    qtbot.waitExposed(widget)
    sizes = []
    widget.resized.connect(lambda c, r: sizes.append((c, r)))
    widget.resize(widget.size_hint_for(60, 20)[0], 400)
    qtbot.waitUntil(lambda: bool(sizes), timeout=3000)
    columns, rows = sizes[-1]
    assert (columns, rows) == (widget.columns, widget.rows)
    assert widget.screen.columns == columns
    assert widget.screen.lines == rows


def test_resize_never_goes_below_the_minimum_size(qtbot, widget):
    widget.show()
    qtbot.waitExposed(widget)
    widget.resize(5, 5)
    qtbot.waitUntil(lambda: widget.columns == MIN_COLUMNS, timeout=3000)
    assert widget.rows == MIN_ROWS


# Scrolling back through the history


def test_wheel_up_shows_the_history_and_typing_goes_back_to_the_end(
    widget, typed
):
    for number in range(80):
        widget.feed_text(f"line {number:02d}\n")
    bottom = _lines(widget)
    assert any(line.startswith("line 79") for line in bottom)
    wheel = QWheelEvent(
        QPointF(10, 10),
        QPointF(10, 10),
        QPoint(0, 0),
        QPoint(0, 120),
        Qt.MouseButton.NoButton,
        NONE,
        Qt.ScrollPhase.NoScrollPhase,
        False,
    )
    widget.wheelEvent(wheel)
    scrolled = _lines(widget)
    assert scrolled != bottom
    assert widget.screen.history.position < widget.screen.history.size
    widget.keyPressEvent(_key(Qt.Key.Key_A, NONE, "a"))
    assert typed == [b"a"]
    assert widget.screen.history.position == widget.screen.history.size
    assert _lines(widget) == bottom


# Painting


def test_paint_does_not_fail(widget):
    widget.feed(b"\x1b[32mgreen\x1b[0m and \x1b[7mreverse\x1b[0m\r\n")
    widget.feed_text("second line")
    widget.resize(600, 300)
    pixmap = widget.grab()
    assert not pixmap.isNull()


def test_paint_with_a_selection_does_not_fail(widget):
    widget.feed(b"alpha beta\r\ngamma delta\r\n")
    _select(widget, (2, 0), (8, 1))
    assert not widget.grab().isNull()
