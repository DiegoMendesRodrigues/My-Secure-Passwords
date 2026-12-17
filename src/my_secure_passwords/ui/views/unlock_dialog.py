"""First screen: create a vault or unlock an existing one."""

from pathlib import Path

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import (
    APP_NAME,
    MIN_MASTER_PASSWORD_LENGTH,
)
from my_secure_passwords.core.errors import VaultError
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.components.strength_bar import StrengthBar
from my_secure_passwords.ui.icons import app_icon, icon, menu_icon
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.views import transfer

VAULT_FILTER = "My Secure Passwords (*.msp)"


class UnlockDialog(QDialog):
    """Ask for the master password of a vault file.

    A file that does not exist yet is created. ``unlocked`` delivers the
    repository, which the receiver must close, and the service.
    """

    unlocked = Signal(object, object)

    def __init__(
        self,
        path: Path,
        kdf: KdfParams | None = None,
        parent: QWidget | None = None,
    ) -> None:
        """Start on ``path``; ``kdf`` overrides the cost for new vaults."""
        super().__init__(parent)
        self._kdf = kdf
        self.path = Path(path)
        self.setWindowTitle(APP_NAME)
        self.setMinimumWidth(650)
        self.title = QLabel(APP_NAME)
        self.title.setObjectName("appTitle")
        self.file_label = QLabel()
        self.file_label.setWordWrap(True)
        self.file_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.password = QLineEdit()
        self.repeat = QLineEdit()
        for field in (self.password, self.repeat):
            field.setEchoMode(QLineEdit.EchoMode.Password)
            field.textChanged.connect(lambda *_: self._validate())
        self.strength = StrengthBar()
        self.password.textChanged.connect(self.strength.set_password)
        self.warning = QLabel(
            self.tr(
                "The master password cannot be recovered. If you forget "
                "it, the vault is lost. Use at least {0} characters."
            ).format(MIN_MASTER_PASSWORD_LENGTH)
        )
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.error = QLabel()
        self.error.setObjectName("warning")
        self.error.setWordWrap(True)
        self.submit = QPushButton()
        self.submit.setDefault(True)
        self.submit.clicked.connect(lambda *_: self._submit())
        self.cancel = QPushButton(self.tr("Cancel"))
        self.cancel.setAutoDefault(False)
        self.cancel.clicked.connect(lambda *_: self.reject())
        for button in (self.submit, self.cancel):
            button.setProperty("tall", True)
            button.setMinimumWidth(144)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(self._header())
        separator = QFrame()
        separator.setObjectName("separator")
        layout.addWidget(separator)

        body = QVBoxLayout()
        body.setContentsMargins(16, 20, 16, 16)
        body.setSpacing(16)
        layout.addLayout(body)
        self._form = QFormLayout()
        self._form.addRow(self.tr("Master password"), self.password)
        self._form.addRow("", self.strength)
        self._form.addRow(self.tr("Repeat password"), self.repeat)
        self._form.addRow(self.warning)
        self._form.addRow(self.error)
        body.addLayout(self._form)
        buttons = QHBoxLayout()
        buttons.setSpacing(16)
        buttons.addStretch()
        buttons.addWidget(self.submit)
        buttons.addWidget(self.cancel)
        body.addLayout(buttons)
        self.set_path(self.path)

    def _header(self) -> QHBoxLayout:
        """Build the icon, the name and the file in use."""
        self.logo = QLabel()
        self.logo.setPixmap(
            app_icon().pixmap(QSize(88, 88), self.devicePixelRatioF())
        )
        self.logo.setAccessibleName(APP_NAME)

        self.files_menu = QMenu(self)
        self.open_action = self.files_menu.addAction(
            self.tr("Open another file…")
        )
        self.open_action.triggered.connect(lambda *_: self._choose_existing())
        self.new_action = self.files_menu.addAction(self.tr("New vault…"))
        self.new_action.triggered.connect(lambda *_: self._choose_new())
        self.restore_action = self.files_menu.addAction(
            self.tr("Restore a backup…")
        )
        self.restore_action.triggered.connect(
            lambda *_: self._restore_backup()
        )
        self.files_menu.addSeparator()
        # The remote mode does not exist yet.
        self.service_action = self.files_menu.addAction(
            self.tr("Use the web service (coming soon)")
        )
        self.service_action.setEnabled(False)
        for action, name in (
            (self.open_action, "folder-open"),
            (self.new_action, "folder-plus"),
            (self.restore_action, "archive-restore"),
            (self.service_action, "globe"),
        ):
            action.setIcon(menu_icon(name))

        self.source_button = QToolButton()
        self.source_button.setIcon(icon("folder-open", "#ffffff"))
        self.source_button.setIconSize(QSize(20, 20))
        self.source_button.setFixedSize(36, 32)
        tip = self.tr("Choose where the passwords are")
        self.source_button.setToolTip(tip)
        self.source_button.setAccessibleName(tip)
        self.source_button.setMenu(self.files_menu)
        self.source_button.setPopupMode(
            QToolButton.ToolButtonPopupMode.InstantPopup
        )

        location = QHBoxLayout()
        location.setSpacing(12)
        location.addWidget(self.file_label, 1)
        location.addWidget(self.source_button)
        names = QVBoxLayout()
        names.setSpacing(2)
        names.addStretch()
        names.addWidget(self.title)
        names.addLayout(location)
        names.addStretch()
        header = QHBoxLayout()
        header.setContentsMargins(24, 18, 24, 18)
        header.setSpacing(20)
        header.addWidget(self.logo)
        header.addLayout(names, 1)
        return header

    @property
    def creating(self) -> bool:
        """Tell whether submitting creates a new vault."""
        return not self.path.exists()

    def set_path(self, path: Path) -> None:
        """Switch to another vault file."""
        self.path = Path(path)
        creating = self.creating
        self.file_label.setText(str(self.path))
        self.submit.setText(
            self.tr("Create vault") if creating else self.tr("Unlock")
        )
        for widget in (self.strength, self.repeat, self.warning):
            self._form.setRowVisible(widget, creating)
        self._show_error("")
        self.password.clear()
        self.repeat.clear()
        self.password.setFocus()
        self._validate()
        if self.isVisible():
            self.adjustSize()

    def _show_error(self, text: str) -> None:
        """Show a message, or hide the row when there is none."""
        self.error.setText(text)
        self._form.setRowVisible(self.error, bool(text))

    def _validate(self) -> None:
        text = self.password.text()
        if self.creating:
            ready = (
                len(text) >= MIN_MASTER_PASSWORD_LENGTH
                and text == self.repeat.text()
            )
        else:
            ready = bool(text)
        self.submit.setEnabled(ready)

    def _submit(self) -> None:
        if not self.submit.isEnabled():
            return
        self._show_error("")
        self.setCursor(Qt.CursorShape.WaitCursor)
        try:
            repository, service = self._open(self.password.text())
        except (VaultError, OSError) as error:
            self._show_error(describe(error))
            self.password.selectAll()
            return
        finally:
            self.unsetCursor()
        self.password.clear()
        self.repeat.clear()
        self.unlocked.emit(repository, service)
        self.accept()

    def _open(self, password: str) -> tuple[SqliteRepository, VaultService]:
        creating = self.creating
        repository = (
            SqliteRepository.create(self.path)
            if creating
            else SqliteRepository.open(self.path)
        )
        try:
            if creating:
                service = VaultService.create(repository, password, self._kdf)
            else:
                service = VaultService.unlock(repository, password)
        except BaseException:
            repository.close()
            if creating:
                self.path.unlink(missing_ok=True)
            raise
        return repository, service

    def _choose_existing(self) -> None:
        name, _filter = QFileDialog.getOpenFileName(
            self, self.tr("Open vault"), str(self.path.parent), VAULT_FILTER
        )
        if name:
            self.set_path(Path(name))

    def _restore_backup(self) -> None:
        restored = transfer.restore_backup(self, self.path.parent)
        if restored is not None:
            self.set_path(restored)

    def _choose_new(self) -> None:
        name, _filter = QFileDialog.getSaveFileName(
            self,
            self.tr("New vault"),
            str(self.path.parent),
            VAULT_FILTER,
            options=QFileDialog.Option.DontConfirmOverwrite,
        )
        if name:
            path = Path(name)
            if not path.suffix:
                path = path.with_suffix(".msp")
            self.set_path(path)
