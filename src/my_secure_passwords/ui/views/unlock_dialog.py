"""First screen: create a vault or unlock an existing one."""

from pathlib import Path

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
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
from my_secure_passwords.ui.icons import app_icon
from my_secure_passwords.ui.messages import describe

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
        self.setMinimumWidth(520)
        self.title = QLabel()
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
        open_button = QPushButton(self.tr("Open another file…"))
        new_button = QPushButton(self.tr("New vault…"))
        files = QHBoxLayout()
        for button, action in (
            (open_button, self._choose_existing),
            (new_button, self._choose_new),
        ):
            button.setAutoDefault(False)
            button.clicked.connect(lambda *_, run=action: run())
            files.addWidget(button)
        files.addStretch()

        for button in (
            self.submit,
            open_button,
            new_button,
        ):
            button.setProperty("tall", True)

        self._form = QFormLayout(self)
        self.logo = QLabel()
        self.logo.setPixmap(
            app_icon().pixmap(QSize(96, 96), self.devicePixelRatioF())
        )
        self.logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.logo.setAccessibleName(APP_NAME)
        self._form.addRow(self.logo)
        self._form.addRow(self.title)
        self._form.addRow(self.file_label)
        self._form.addRow(self.tr("Master password"), self.password)
        self._form.addRow("", self.strength)
        self._form.addRow(self.tr("Repeat password"), self.repeat)
        self._form.addRow(self.warning)
        self._form.addRow(self.error)
        self._form.addRow(self.submit)
        self._form.addRow(files)
        self.set_path(self.path)

    @property
    def creating(self) -> bool:
        """Tell whether submitting creates a new vault."""
        return not self.path.exists()

    def set_path(self, path: Path) -> None:
        """Switch to another vault file."""
        self.path = Path(path)
        creating = self.creating
        self.title.setText(
            self.tr("Create your vault")
            if creating
            else self.tr("Unlock your vault")
        )
        self.file_label.setText(str(self.path))
        self.submit.setText(
            self.tr("Create vault") if creating else self.tr("Unlock")
        )
        for widget in (self.strength, self.repeat, self.warning):
            self._form.setRowVisible(widget, creating)
        self.password.clear()
        self.repeat.clear()
        self.error.clear()
        self.password.setFocus()
        self._validate()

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
        self.error.clear()
        self.setCursor(Qt.CursorShape.WaitCursor)
        try:
            repository, service = self._open(self.password.text())
        except (VaultError, OSError) as error:
            self.error.setText(describe(error))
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
