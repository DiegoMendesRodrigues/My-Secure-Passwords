"""Move between the unlock screen and the main window, and auto-lock."""

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSettings, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QMenu

from my_secure_passwords.config import default_vault_path
from my_secure_passwords.core.credential_store import CredentialStore
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.remote_repository import RemoteRepository
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.shortcuts import shortcuts
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog
from my_secure_passwords.ui.views.web_service import MoveResult
from my_secure_passwords.utils import temp_files
from my_secure_passwords.utils.clipboard import SecretClipboard

_LAST_VAULT = "vault/last_path"
_MODE = "vault/mode"
_REMOTE_URL = "vault/remote_url"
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
        secrets: CredentialStore | None = None,
    ) -> None:
        """``kdf`` overrides the cost of new vaults, for tests.

        ``secrets`` holds the access tokens of the web service; the system
        credential vault is used when it is omitted.
        """
        super().__init__(app)
        self._secrets = secrets
        self._rename_after: Path | None = None
        self._app = app
        self._settings = settings if settings is not None else QSettings()
        self._kdf = kdf
        self.preferences = Preferences(self._settings)
        shortcuts.bind(self._settings)
        self._repository: SqliteRepository | RemoteRepository | None = None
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
        remote = self._settings.value(_REMOTE_URL)
        use_remote = self._settings.value(_MODE) == "remote" and bool(remote)
        dialog = UnlockDialog(
            path or default_vault_path(),
            self._kdf,
            remote_url=str(remote) if use_remote else None,
            settings=self._settings,
            secrets=self._secrets,
        )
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
        self,
        repository: SqliteRepository | RemoteRepository,
        service: VaultService,
    ) -> None:
        self._repository = repository
        if isinstance(repository, RemoteRepository):
            self._settings.setValue(_MODE, "remote")
            self._settings.setValue(_REMOTE_URL, repository.base_url)
        else:
            self._settings.setValue(_MODE, "local")
            self._settings.setValue(_LAST_VAULT, str(repository.path))
        self.session = Session(service)
        self.session.add_lock_listener(self._locked)
        self.window = self._new_window()
        self.window.showMaximized()
        self._timer.start()

    def _new_window(self) -> MainWindow:
        window = MainWindow(
            self.session,
            self.clipboard,
            secrets=self._secrets,
            preferences=self.preferences,
        )
        window.closed.connect(self._quit)
        window.vault_moved.connect(self._moved)
        window.preferences_changed.connect(self._preferences_changed)
        return window

    def _preferences_changed(self) -> None:
        """Apply the new preferences; a new language rebuilds the window."""
        before = QApplication.translate("MainWindow", "File")
        self.preferences.apply(self._app)
        if (
            QApplication.translate("MainWindow", "File") == before
            or self.window is None
            or self.session is None
        ):
            return
        # Deferred: this runs inside an event of the old window.
        QTimer.singleShot(0, self, self._rebuild_window)

    def _rebuild_window(self) -> None:
        """Replace the main window so that every text is translated."""
        old = self.window
        if old is None or self.session is None:
            return
        old.closed.disconnect(self._quit)
        geometry = old.geometry()
        maximized = old.isMaximized()
        old.wipe()
        old.hide()
        old.deleteLater()
        self.window = self._new_window()
        self.window.setGeometry(geometry)
        if maximized:
            self.window.showMaximized()
        else:
            self.window.show()

    def _moved(self, result: MoveResult) -> None:
        """Remember where the vault went and ask for the password again."""
        if result.remote_url:
            self._settings.setValue(_MODE, "remote")
            self._settings.setValue(_REMOTE_URL, result.remote_url)
        elif result.path is not None:
            self._settings.setValue(_MODE, "local")
            self._settings.setValue(_LAST_VAULT, str(result.path))
        self._rename_after = result.rename_after
        if self.session is not None:
            self.session.lock()

    def _rename_moved_file(self) -> None:
        """Keep the old local file under another name after a move."""
        path, self._rename_after = self._rename_after, None
        if path is None or not path.exists():
            return
        stamp = f"{datetime.now():%Y-%m-%d}"
        target = path.with_name(
            f"{path.stem} (local copy {stamp}){path.suffix}"
        )
        number = 2
        while target.exists():
            target = path.with_name(
                f"{path.stem} (local copy {stamp} {number}){path.suffix}"
            )
            number += 1
        try:
            path.rename(target)
        except OSError:
            pass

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
        temp_files.cleanup()
        for widget in self._app.topLevelWidgets():
            if isinstance(widget, QDialog | QMenu) and widget.isVisible():
                widget.close()
        window.hide()
        window.deleteLater()
        self._release()
        self._rename_moved_file()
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
