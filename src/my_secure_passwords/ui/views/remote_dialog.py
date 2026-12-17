"""Dialogs to reach the web service and to show a new access token."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.core.errors import ValidationError
from my_secure_passwords.models.remote_repository import normalize_url


class ConnectDialog(QDialog):
    """Ask for the address of the service and how to reach the vault.

    Either an access token of an existing vault, or an invite code to
    create a new one (the app then generates the token).
    """

    def __init__(
        self,
        parent: QWidget | None = None,
        url: str = "",
        create_only: bool = False,
        token: str = "",
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Web service"))
        self.setMinimumWidth(560)
        intro = QLabel(
            self.tr(
                "<b>What is the web service?</b><br>"
                "It keeps your vault on a server instead of a file on this "
                "computer, so you can open it from several computers. The "
                "server only stores encrypted data: it never receives your "
                "master password.<br><br>"
                "<b>How to use it</b><br>"
                "1. Type the <b>service address</b> (https://), given by "
                "whoever runs the service.<br>"
                "2. <b>Vault that already exists</b>: type its access "
                "token. It is saved in the credential vault of this "
                "computer, so you only type it once; the program remembers "
                "the service and opens it next time.<br>"
                "3. <b>New vault</b>: check the box and type the invite "
                "code from the administrator. The program creates the "
                "access token, saves it and shows it once, so keep a "
                "copy.<br>"
                "4. Click Continue, then type your master password on the "
                "unlock screen. For a new vault, choose it there; it "
                "cannot be recovered."
            )
        )
        intro.setTextFormat(Qt.TextFormat.RichText)
        intro.setWordWrap(True)
        self.url_edit = QLineEdit(url)
        self.url_edit.setPlaceholderText("https://")
        self.token_edit = QLineEdit(token)
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.create_box = QCheckBox(
            self.tr("Create a new vault on the service")
        )
        self.invite_edit = QLineEdit()
        self.error = QLabel()
        self.error.setObjectName("warning")
        self.error.setWordWrap(True)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        self.ok_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.ok_button.setText(self.tr("Continue"))
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            self.tr("Cancel")
        )
        for button in buttons.buttons():
            button.setProperty("tall", True)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)

        self._form = QFormLayout()
        self._form.addRow(self.tr("Service address"), self.url_edit)
        self._form.addRow(self.create_box)
        self._form.addRow(self.tr("Access token"), self.token_edit)
        self._form.addRow(self.tr("Invite code"), self.invite_edit)
        layout = QVBoxLayout(self)
        layout.addWidget(intro)
        layout.addLayout(self._form)
        layout.addWidget(self.error)
        layout.addWidget(buttons)
        self.create_box.toggled.connect(lambda *_: self._refresh())
        for field in (self.url_edit, self.token_edit, self.invite_edit):
            field.textChanged.connect(lambda *_: self._refresh())
        if create_only:
            self.create_box.setChecked(True)
            self.create_box.setVisible(False)
        self._refresh()

    @property
    def creating(self) -> bool:
        """Tell whether a new vault is to be created."""
        return self.create_box.isChecked()

    def url(self) -> str:
        """Return the address typed by the user."""
        return self.url_edit.text().strip()

    def token(self) -> str:
        """Return the access token typed for an existing vault."""
        return self.token_edit.text().strip()

    def invite(self) -> str:
        """Return the invite code typed for a new vault."""
        return self.invite_edit.text().strip()

    def _refresh(self) -> None:
        creating = self.creating
        self._form.setRowVisible(self.token_edit, not creating)
        self._form.setRowVisible(self.invite_edit, creating)
        secret = self.invite() if creating else self.token()
        self.ok_button.setEnabled(bool(self.url()) and bool(secret))
        self.error.setText("")
        self.adjustSize()

    def _accept(self) -> None:
        try:
            normalize_url(self.url())
        except ValidationError:
            self.error.setText(self.tr("The address must start with https://"))
            return
        self.accept()


class TokenDialog(QDialog):
    """Show a new access token once, so that the user can keep it."""

    def __init__(self, token: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Access token"))
        self.setMinimumWidth(520)
        text = QLabel(
            self.tr(
                "This is the access token of your vault on the web service. "
                "It is saved in the credential vault of this computer. Keep "
                "a copy: you need it, with your master password, to open "
                "the vault on another computer. It is shown only now."
            )
        )
        text.setWordWrap(True)
        self.token_edit = QLineEdit(token)
        self.token_edit.setReadOnly(True)
        self.copy_button = QPushButton(self.tr("Copy"))
        self.copy_button.clicked.connect(
            lambda *_: QGuiApplication.clipboard().setText(token)
        )
        close = QPushButton(self.tr("I saved it"))
        close.setDefault(True)
        close.clicked.connect(lambda *_: self.accept())
        for button in (self.copy_button, close):
            button.setProperty("tall", True)
        layout = QVBoxLayout(self)
        layout.addWidget(text)
        layout.addWidget(self.token_edit)
        layout.addWidget(self.copy_button)
        layout.addWidget(close)
