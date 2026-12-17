"""A small notice shown while a change is being saved."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import TypeVar

from PySide6.QtCore import QElapsedTimer, QEventLoop, Qt, QTimer
from PySide6.QtGui import QTransform
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QWidget,
)

from my_secure_passwords.ui.icons import icon

_T = TypeVar("_T")

# A save on a local file is over in a blink; the notice stays at least this
# long (in milliseconds) so that it can be seen.
MIN_VISIBLE_MS = 800
_FRAME_MS = 60
_STEP_DEGREES = 30


class BusyNotice(QDialog):
    """A frameless box with an icon and a message, centered on a window."""

    def __init__(self, text: str, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.CustomizeWindowHint
        )
        self.setModal(True)
        self.setObjectName("busyNotice")
        self.setStyleSheet("#busyNotice { border: 1px solid palette(mid); }")
        self.picture = QLabel()
        self._base = icon("refresh-cw").pixmap(28, 28)
        self._angle = 0
        self.picture.setPixmap(self._base)
        self.picture.setFixedSize(34, 34)
        self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.message = QLabel(text)
        font = self.message.font()
        font.setBold(True)
        self.message.setFont(font)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(22, 16, 22, 16)
        layout.setSpacing(12)
        layout.addWidget(self.picture)
        layout.addWidget(self.message)

    def spin(self) -> None:
        """Turn the icon one step."""
        self._angle = (self._angle + _STEP_DEGREES) % 360
        self.picture.setPixmap(
            self._base.transformed(
                QTransform().rotate(self._angle),
                Qt.TransformationMode.SmoothTransformation,
            )
        )

    def run(self, work: Callable[[], _T]) -> _T:
        """Run ``work`` in another thread while the icon keeps turning.

        The result is returned, or the exception raised, here in the
        interface thread. ``work`` must not touch widgets.
        """
        loop = QEventLoop()
        spinner = QTimer()
        spinner.timeout.connect(self.spin)
        spinner.start(_FRAME_MS)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(work)
            poll = QTimer()
            poll.timeout.connect(lambda: future.done() and loop.quit())
            poll.start(15)
            if not future.done():
                loop.exec()
            poll.stop()
            spinner.stop()
            return future.result()

    def keep_visible(self, milliseconds: int) -> None:
        """Keep the notice on the screen, turning, for a while."""
        if milliseconds <= 0:
            return
        loop = QEventLoop()
        spinner = QTimer()
        spinner.timeout.connect(self.spin)
        spinner.start(_FRAME_MS)
        QTimer.singleShot(milliseconds, loop.quit)
        loop.exec()
        spinner.stop()

    def center(self) -> None:
        """Place the notice in the middle of its parent window."""
        parent = self.parentWidget()
        if parent is not None:
            self.adjustSize()
            self.move(parent.geometry().center() - self.rect().center())


@contextmanager
def busy(parent: QWidget, text: str) -> Iterator[BusyNotice]:
    """Show the notice while the block runs, then remove it.

    The work runs in the interface thread, so the notice is painted before
    it starts.
    """
    notice = BusyNotice(text, parent)
    notice.center()
    notice.show()
    notice.raise_()
    QApplication.processEvents()
    clock = QElapsedTimer()
    clock.start()
    try:
        yield notice
    finally:
        notice.keep_visible(MIN_VISIBLE_MS - clock.elapsed())
        notice.close()
        notice.deleteLater()
