"""Copy secrets to the clipboard and remove them shortly after."""

import hashlib

from PySide6.QtCore import QByteArray, QMimeData, QObject, QTimer
from PySide6.QtGui import QClipboard, QGuiApplication

CLEAR_TIMEOUT_MS = 30 * 1000

# Windows reads these formats to keep the content out of the clipboard
# history and of the cloud clipboard.
_WINDOWS_FORMAT = 'application/x-qt-windows-mime;value="{}"'
_DWORD_ZERO = bytes(4)
_PRIVACY_FORMATS = {
    _WINDOWS_FORMAT.format(
        "ExcludeClipboardContentFromMonitorProcessing"
    ): _DWORD_ZERO,
    _WINDOWS_FORMAT.format("CanIncludeInClipboardHistory"): _DWORD_ZERO,
    _WINDOWS_FORMAT.format("CanUploadToCloudClipboard"): _DWORD_ZERO,
    # Honoured by KDE's clipboard manager and some others on Linux.
    "x-kde-passwordManagerHint": b"secret",
}


def _digest(text: str) -> bytes:
    """Return a fingerprint, so the secret is not kept for comparison."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


class SecretClipboard(QObject):
    """Clipboard access for user names and passwords.

    The content is cleared after the timeout, when the application quits
    and on request, but only while it is still what was copied here.
    """

    def __init__(
        self,
        clipboard: QClipboard | None = None,
        timeout_ms: int = CLEAR_TIMEOUT_MS,
        parent: QObject | None = None,
    ) -> None:
        """Use the application clipboard unless one is given."""
        super().__init__(parent)
        self._clipboard = clipboard or QGuiApplication.clipboard()
        self._copied: bytes | None = None
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(timeout_ms)
        self._timer.timeout.connect(self.clear)
        app = QGuiApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self.clear)

    @property
    def is_pending(self) -> bool:
        """Tell whether a copied secret is waiting to be cleared."""
        return self._copied is not None

    def copy(self, text: str) -> None:
        """Place ``text`` on the clipboard and restart the countdown."""
        if not text:
            return
        data = QMimeData()
        data.setText(text)
        for mime_format, value in _PRIVACY_FORMATS.items():
            data.setData(mime_format, QByteArray(value))
        self._clipboard.setMimeData(data)
        self._copied = _digest(text)
        self._timer.start()

    def clear(self) -> None:
        """Empty the clipboard if it still holds the copied secret."""
        self._timer.stop()
        copied, self._copied = self._copied, None
        if copied is not None and _digest(self._clipboard.text()) == copied:
            self._clipboard.clear()
