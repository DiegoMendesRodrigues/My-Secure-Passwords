"""Keep every window of the application out of screen captures."""

from PySide6.QtCore import QEvent, QObject
from PySide6.QtWidgets import QApplication, QWidget

from my_secure_passwords.utils.hardening import set_capture_protection


class CaptureGuard(QObject):
    """Mark each top-level window as it appears, while enabled."""

    def __init__(self) -> None:
        super().__init__()
        self._enabled = False
        self._installed = False

    @property
    def enabled(self) -> bool:
        """Tell whether windows are being kept out of captures."""
        return self._enabled

    def install(self, app: QApplication) -> None:
        """Start watching the windows of the application."""
        if not self._installed:
            app.installEventFilter(self)
            self._installed = True

    def set_enabled(self, enabled: bool) -> None:
        """Turn the protection on or off, for the windows already open too."""
        self._enabled = enabled
        if not self._installed:
            return
        for widget in QApplication.topLevelWidgets():
            if widget.isWindow() and widget.isVisible():
                self._mark(widget)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Mark a window the moment it is shown."""
        if (
            event.type() == QEvent.Type.Show
            and isinstance(watched, QWidget)
            and watched.isWindow()
        ):
            self._mark(watched)
        return False

    def _mark(self, widget: QWidget) -> None:
        set_capture_protection(int(widget.winId()), self._enabled)


guard = CaptureGuard()
