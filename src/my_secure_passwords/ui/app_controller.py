"""Move between the unlock screen and the main window, and auto-lock."""

from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSettings, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QMenu

from my_secure_passwords.config import default_vault_path
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog
from my_secure_passwords.utils.clipboard import SecretClipboard

_LAST_VAULT = "vault/last_path"
_ACTIVITY = frozenset(
    {
        QEvent.Type.KeyPress,
        QEvent.Type.MouseButtonPress,
        QEvent.Type.MouseMove,
        QEvent.Type.Wheel,
    }
)


class AppController(QObject):
    """Own the open vault and the window that shows it."""

    def __init__(
        self,
        app: QApplication,
        settings: QSettings | None = None,
        kdf: KdfParams | None = None,
    ) -> None:
        """``kdf`` overrides the cost of new vaults, for tests."""
        super().__init__(app)
        self._app = app
        self._settings = settings if settings is not None else QSettings()
        self._kdf = kdf
        self._repository: SqliteRepository | None = None
        self.clipboard = SecretClipboard(parent=self)
        self.session: Session | None = None
        self.window: MainWindow | None = None
        self.unlock_dialog: UnlockDialog | None = None
        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._check)
        app.installEventFilter(self)
        app.aboutToQuit.connect(self._release)

    def start(self) -> None:
        """Show the unlock screen."""
        last = self._settings.value(_LAST_VAULT)
        path = Path(last) if last and Path(last).is_file() else None
        dialog = UnlockDialog(path or default_vault_path(), self._kdf)
        dialog.unlocked.connect(self._open)
        dialog.rejected.connect(self._app.quit)
        self.unlock_dialog = dialog
        dialog.show()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Count user input as activity."""
        if self.session is not None and event.type() in _ACTIVITY:
            self.session.activity()
        return False

    def _open(
        self, repository: SqliteRepository, service: VaultService
    ) -> None:
        self._repository = repository
        self._settings.setValue(_LAST_VAULT, str(repository.path))
        self.session = Session(service)
        self.session.add_lock_listener(self._locked)
        self.window = MainWindow(self.session, self.clipboard)
        self.window.closed.connect(self._quit)
        self.window.show()
        self._timer.start()

    def _check(self) -> None:
        if self.session is not None:
            self.session.check()

    def _locked(self) -> None:
        """Close everything that shows secrets and ask again."""
        # Deferred: the lock can happen inside an event of the window.
        QTimer.singleShot(0, self, self._close_vault_and_restart)

    def _close_vault_and_restart(self) -> None:
        if self.window is None:
            return
        window, self.window = self.window, None
        window.wipe()
        for widget in self._app.topLevelWidgets():
            if isinstance(widget, QDialog | QMenu) and widget.isVisible():
                widget.close()
        window.hide()
        window.deleteLater()
        self._release()
        self.start()

    def _release(self) -> None:
        """Forget the data key and close the file."""
        self._timer.stop()
        self.clipboard.clear()
        session, self.session = self.session, None
        if session is not None:
            session.lock()
        if self._repository is not None:
            self._repository.close()
            self._repository = None

    def _quit(self) -> None:
        self.window = None
        self._release()
        self._app.quit()
