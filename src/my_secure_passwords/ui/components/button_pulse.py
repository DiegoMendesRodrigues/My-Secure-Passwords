"""Make every push and tool button pulse when it is used."""

from PySide6.QtCore import (
    QEvent,
    QObject,
    QPoint,
    QPointF,
    Qt,
    QVariantAnimation,
)
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import (
    QApplication,
    QGraphicsEffect,
    QPushButton,
    QToolButton,
    QWidget,
)

DURATION_MS = 260
# The button shrinks and comes back: growing would be clipped by neighbors.
SMALLEST_SCALE = 0.86
_KEYS = (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter)


class PulseEffect(QGraphicsEffect):
    """Draw a widget scaled around its center, once, then remove itself."""

    def __init__(self, widget: QWidget) -> None:
        super().__init__(widget)
        self.scale = 1.0
        self.animation = QVariantAnimation(self)
        self.animation.setDuration(DURATION_MS)
        self.animation.setStartValue(1.0)
        self.animation.setKeyValueAt(0.4, SMALLEST_SCALE)
        self.animation.setEndValue(1.0)
        self.animation.valueChanged.connect(self._resize)
        self.animation.finished.connect(lambda: widget.setGraphicsEffect(None))

    def _resize(self, value: float) -> None:
        self.scale = value
        self.update()

    def draw(self, painter: QPainter) -> None:
        """Paint a picture of the widget at the current scale."""
        offset = QPoint()
        picture = self.sourcePixmap(
            Qt.CoordinateSystem.LogicalCoordinates, offset
        )
        size = picture.deviceIndependentSize()
        center = QPointF(offset) + QPointF(size.width(), size.height()) / 2
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.translate(center)
        painter.scale(self.scale, self.scale)
        painter.translate(-center)
        painter.drawPixmap(offset, picture)
        painter.restore()


def pulse(button: QWidget) -> None:
    """Start the pulse of a button, unless one is already running."""
    if isinstance(button.graphicsEffect(), PulseEffect):
        return
    effect = PulseEffect(button)
    button.setGraphicsEffect(effect)
    effect.animation.start()


class ButtonPulse(QObject):
    """Application event filter that pulses the buttons being used."""

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Start a pulse on a click or key press; never consume it."""
        kind = event.type()
        if kind not in (
            QEvent.Type.MouseButtonPress,
            QEvent.Type.KeyPress,
        ) or not isinstance(watched, (QPushButton, QToolButton)):
            return False
        if kind == QEvent.Type.MouseButtonPress:
            used = event.button() == Qt.MouseButton.LeftButton
        else:
            used = event.key() in _KEYS and not event.isAutoRepeat()
        if used and watched.isEnabled():
            pulse(watched)
        return False


def install_button_pulse(app: QApplication) -> ButtonPulse:
    """Pulse every button of the application from now on."""
    watcher = ButtonPulse(app)
    app.installEventFilter(watcher)
    return watcher
