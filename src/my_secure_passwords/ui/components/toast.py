"""A short message beside the mouse pointer that goes away by itself."""

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QCursor
from PySide6.QtWidgets import QLabel, QWidget

DURATION_MS = 1000
# Space between the message and the pointer.
GAP = 8


class Toast(QLabel):
    """Message inside a window; it takes no clicks or focus."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("toast")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setInterval(DURATION_MS)
        self.timer.timeout.connect(self.hide)

    def show_message(self, text: str) -> None:
        """Show ``text``, restarting the time it stays on screen."""
        self.setText(text)
        self.adjustSize()
        self.move(self._beside(QCursor.pos()))
        self.show()
        self.raise_()
        self.timer.start()

    def _beside(self, pointer: QPoint) -> QPoint:
        """Return the position left of the pointer, inside the window."""
        parent = self.parentWidget()
        point = parent.mapFromGlobal(pointer)
        x = point.x() - self.width() - GAP
        y = point.y() - self.height() // 2
        return QPoint(
            max(0, min(x, parent.width() - self.width())),
            max(0, min(y, parent.height() - self.height())),
        )


def show_toast(window: QWidget, text: str) -> Toast:
    """Show a message over ``window``, reusing its previous one."""
    toast = window.findChild(
        Toast, options=Qt.FindChildOption.FindDirectChildrenOnly
    )
    if toast is None:
        toast = Toast(window)
    toast.show_message(text)
    return toast
