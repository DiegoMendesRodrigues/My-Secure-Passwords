"""Dialog to create or edit a credential."""

import dataclasses
import uuid

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QToolButton,
    QWidget,
)

from my_secure_passwords.models.entities import Credential
from my_secure_passwords.ui.components.icon_picker import IconPicker
from my_secure_passwords.ui.components.strength_bar import StrengthBar
from my_secure_passwords.ui.components.toast import show_toast
from my_secure_passwords.ui.icons import icon
from my_secure_passwords.ui.views.generator_dialog import GeneratorDialog
from my_secure_passwords.utils.clipboard import SecretClipboard
from my_secure_passwords.utils.urls import web_url

URL_PREFIX = "https://"


class CredentialDialog(QDialog):
    """Edit every field of a credential."""

    def __init__(
        self,
        credential: Credential,
        categories: list[tuple[uuid.UUID, str]],
        parent: QWidget | None = None,
        clipboard: SecretClipboard | None = None,
    ) -> None:
        """Fill the form; version 0 means a new credential.

        Without a ``clipboard`` the copy buttons stay disabled.
        """
        super().__init__(parent)
        self._credential = credential
        self._clipboard = clipboard
        self.setWindowTitle(
            self.tr("Edit credential")
            if credential.version
            else self.tr("New credential")
        )
        self.setMinimumWidth(480)
        self.category = QComboBox()
        for category_id, label in categories:
            self.category.addItem(label, str(category_id))
        self.category.setCurrentIndex(
            self.category.findData(str(credential.category_id))
        )
        self.name = QLineEdit(credential.name)
        self.description = QPlainTextEdit(credential.description)
        self.description.setFixedHeight(70)
        self.description.setTabChangesFocus(True)
        self.url = QLineEdit(credential.url or URL_PREFIX)
        self.url.textEdited.connect(self._drop_doubled_prefix)
        self.username = QLineEdit(credential.username)
        self.password = QLineEdit(credential.password)
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_button = QPushButton()
        self._describe_show_button(False)
        self.show_button.setCheckable(True)
        self.show_button.toggled.connect(self._toggle_password)
        self.generate_button = QPushButton()
        self._describe(self.generate_button, "settings", self.tr("Generate"))
        self.generate_button.clicked.connect(lambda *_: self._generate())
        for button in (self.show_button, self.generate_button):
            button.setAutoDefault(False)
        password_row = QHBoxLayout()
        password_row.addWidget(self.password, 1)
        password_row.addWidget(self.show_button)
        password_row.addWidget(self.generate_button)
        self.strength = StrengthBar()
        self.strength.set_password(credential.password)
        self.password.textChanged.connect(self.strength.set_password)
        self.icons = IconPicker(credential.icon)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        self.open_url_button = self._icon_button(
            "external-link", self.tr("Open in browser"), self._open_url
        )
        self.copy_username_button = self._icon_button(
            "copy",
            self.tr("Copy user name"),
            lambda: self._copy(self.username),
        )
        self.copy_password_button = self._icon_button(
            "copy",
            self.tr("Copy password"),
            lambda: self._copy(self.password),
        )
        password_row.addWidget(self.copy_password_button)
        for field in (self.url, self.username, self.password):
            field.textChanged.connect(lambda *_: self._update_buttons())
        self._update_buttons()
        for button in (
            self.open_url_button,
            self.copy_username_button,
            self.copy_password_button,
            self.show_button,
            self.generate_button,
        ):
            button.setFixedSize(34, 28)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        save = buttons.button(QDialogButtonBox.StandardButton.Save)
        save.setIcon(icon("save", "#ffffff"))
        cancel = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel.setIcon(icon("x", "#ffffff"))
        for button in (save, cancel):
            button.setProperty("tall", True)
        self._save = save
        for field in (self.name, self.username, self.password):
            field.textChanged.connect(lambda *_: self._validate())
        self._validate()

        layout = QFormLayout(self)
        layout.addRow(self.tr("Category"), self.category)
        layout.addRow(self.tr("Name") + " *", self.name)
        layout.addRow(self.tr("Description"), self.description)
        layout.addRow(
            self.tr("URL"), self._row(self.url, self.open_url_button)
        )
        layout.addRow(
            self.tr("User name") + " *",
            self._row(self.username, self.copy_username_button),
        )
        layout.addRow(self.tr("Password") + " *", password_row)
        layout.addRow("", self.strength)
        layout.addRow(self.tr("Icon"), self.icons)
        layout.addRow(buttons)

    def result_credential(self) -> Credential:
        """Return the credential with the values of the form."""
        return dataclasses.replace(
            self._credential,
            category_id=uuid.UUID(self.category.currentData()),
            name=self.name.text().strip(),
            description=self.description.toPlainText(),
            url=self._url(),
            username=self.username.text(),
            password=self.password.text(),
            icon=self.icons.selected_icon(),
        )

    def _url(self) -> str:
        """Return the typed address; the bare prefix means none."""
        text = self.url.text().strip()
        return "" if text == URL_PREFIX else text

    def _drop_doubled_prefix(self, text: str) -> None:
        """Clean an address pasted after the prefilled prefix."""
        for scheme in ("https://", "http://"):
            if text.startswith(URL_PREFIX + scheme):
                self.url.setText(text[len(URL_PREFIX) :])

    def _icon_button(self, name, tip, action) -> QToolButton:
        button = QToolButton()
        button.setIcon(icon(name, "#ffffff"))
        button.setToolTip(tip)
        button.setAccessibleName(tip)
        button.clicked.connect(lambda *_: action())
        return button

    @staticmethod
    def _row(field: QLineEdit, button: QToolButton) -> QHBoxLayout:
        row = QHBoxLayout()
        row.addWidget(field, 1)
        row.addWidget(button)
        return row

    def _update_buttons(self) -> None:
        can_copy = self._clipboard is not None
        self.copy_username_button.setEnabled(
            can_copy and bool(self.username.text())
        )
        self.copy_password_button.setEnabled(
            can_copy and bool(self.password.text())
        )
        self.open_url_button.setEnabled(web_url(self._url()) is not None)

    def _copy(self, field: QLineEdit) -> None:
        if self._clipboard is not None:
            self._clipboard.copy(field.text())
            show_toast(self, self.tr("Copied"))

    def _open_url(self) -> None:
        url = web_url(self._url())
        if url is not None:
            QDesktopServices.openUrl(QUrl(url))

    def _validate(self) -> None:
        """Name, user name and password are required."""
        self._save.setEnabled(
            bool(self.name.text().strip())
            and bool(self.username.text().strip())
            and bool(self.password.text())
        )

    def _toggle_password(self, visible: bool) -> None:
        self.password.setEchoMode(
            QLineEdit.EchoMode.Normal
            if visible
            else QLineEdit.EchoMode.Password
        )
        self._describe_show_button(visible)

    def _describe_show_button(self, visible: bool) -> None:
        if visible:
            self._describe(self.show_button, "eye-off", self.tr("Hide"))
        else:
            self._describe(self.show_button, "eye", self.tr("Show"))

    @staticmethod
    def _describe(button, name: str, tip: str) -> None:
        """Give an icon-only button its drawing and its name."""
        button.setIcon(icon(name, "#ffffff"))
        button.setToolTip(tip)
        button.setAccessibleName(tip)

    def _generate(self) -> None:
        dialog = GeneratorDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.password.setText(dialog.password())
