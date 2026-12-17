"""Dialog to create or edit a credential."""

import dataclasses
import uuid
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QDateTime, QLocale, QUrl
from PySide6.QtGui import QDesktopServices, QKeySequence
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core.vault_format import (
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS,
)
from my_secure_passwords.models.entities import (
    Attachment,
    Credential,
    format_time,
    parse_time,
)
from my_secure_passwords.ui.components.busy import BusyNotice, busy
from my_secure_passwords.ui.components.icon_picker import IconPicker
from my_secure_passwords.ui.components.strength_bar import StrengthBar
from my_secure_passwords.ui.components.toast import show_toast
from my_secure_passwords.ui.icons import icon
from my_secure_passwords.ui.shortcuts import shortcuts
from my_secure_passwords.ui.views.attachment_viewer import (
    AttachmentViewer,
    can_preview,
)
from my_secure_passwords.ui.views.generator_dialog import GeneratorDialog
from my_secure_passwords.utils import temp_files
from my_secure_passwords.utils.clipboard import SecretClipboard
from my_secure_passwords.utils.urls import web_url

URL_PREFIX = "https://"


def _size_text(size: int) -> str:
    """Write a size in bytes the short way, such as 12 KB or 2.5 MB."""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.0f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


class CredentialDialog(QDialog):
    """Edit every field of a credential."""

    def __init__(
        self,
        credential: Credential,
        categories: list[tuple[uuid.UUID, str]],
        parent: QWidget | None = None,
        clipboard: SecretClipboard | None = None,
        attachments: list[Attachment] | None = None,
        on_save: Callable[[BusyNotice], None] | None = None,
    ) -> None:
        """Fill the form; version 0 means a new credential.

        Without a ``clipboard`` the copy buttons stay disabled. The
        ``attachments`` are the files already attached; changes to them are
        reported by :meth:`attachment_changes`, not applied here.
        """
        super().__init__(parent)
        self._credential = credential
        self._on_save = on_save
        self.saved = False
        self._stored: list[Attachment] = list(attachments or [])
        self._removed: list[Attachment] = []
        self._added: list[tuple[str, bytes]] = []
        self._clipboard = clipboard
        self.setWindowTitle(
            self.tr("Edit credential")
            if credential.version
            else self.tr("New credential")
        )
        self.setMinimumWidth(560)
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
        self.expires = QCheckBox(self.tr("Expires on"))
        self.expires_at = QDateTimeEdit()
        self.expires_at.setCalendarPopup(True)
        self.expires_at.setDisplayFormat(
            QLocale().dateTimeFormat(QLocale.FormatType.ShortFormat)
        )
        moment = parse_time(credential.expires_at)
        self.expires.setChecked(moment is not None)
        self.expires_at.setDateTime(
            moment.astimezone().replace(tzinfo=None)
            if moment is not None
            else QDateTime.currentDateTime().addMonths(3)
        )
        self.expires_at.setEnabled(moment is not None)
        self.expires.toggled.connect(self.expires_at.setEnabled)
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
        save.setShortcut(QKeySequence(shortcuts.key("save")))
        cancel.setShortcut(QKeySequence(shortcuts.key("cancel")))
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
        self._build_attachments()
        layout.addRow(self.tr("Attachments"), self._attachment_box)
        expiry_row = QHBoxLayout()
        expiry_row.addWidget(self.expires)
        expiry_row.addWidget(self.expires_at, 1)
        layout.addRow(self.tr("Expiration"), expiry_row)
        layout.addRow(self.tr("Icon"), self.icons)
        layout.addRow(buttons)

    def accept(self) -> None:
        """Save while a notice is shown over the form, then close it.

        With an ``on_save`` function the notice appears the moment Save is
        pressed and stays until the function is done; without one the
        dialog just closes and the caller saves.
        """
        if self._on_save is not None and not self.saved:
            self.saved = True
            with busy(self, self.tr("Saving…")) as notice:
                self._on_save(notice)
        super().accept()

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
            expires_at=self._expires_at(),
        )

    # Attachments

    def _build_attachments(self) -> None:
        """Create the list of files and its buttons."""
        self.attachment_list = QTreeWidget()
        self.attachment_list.setObjectName("attachmentList")
        self.attachment_list.setRootIsDecorated(False)
        self.attachment_list.setHeaderLabels(
            [self.tr("File"), self.tr("Size")]
        )
        self.attachment_list.setFixedHeight(112)
        header = self.attachment_list.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.attachment_list.itemSelectionChanged.connect(
            self._update_attachment_buttons
        )
        self.attachment_list.itemDoubleClicked.connect(
            lambda *_: self.view_attachment()
        )
        self.add_attachment_button = QPushButton(self.tr("Add…"))
        self.add_attachment_button.setIcon(icon("paperclip", "#ffffff"))
        self.view_attachment_button = QPushButton(self.tr("View"))
        self.open_attachment_button = QPushButton(self.tr("Open"))
        self.remove_attachment_button = QPushButton(self.tr("Remove"))
        buttons = (
            self.add_attachment_button,
            self.view_attachment_button,
            self.open_attachment_button,
            self.remove_attachment_button,
        )
        for button in buttons:
            button.setAutoDefault(False)
        self.add_attachment_button.clicked.connect(self.add_attachment)
        self.view_attachment_button.clicked.connect(self.view_attachment)
        self.open_attachment_button.clicked.connect(self.open_attachment)
        self.remove_attachment_button.clicked.connect(self.remove_attachment)
        row = QHBoxLayout()
        for button in buttons:
            row.addWidget(button)
        row.addStretch(1)
        self._attachment_box = QWidget()
        box = QVBoxLayout(self._attachment_box)
        box.setContentsMargins(0, 0, 0, 0)
        box.addWidget(self.attachment_list)
        box.addLayout(row)
        self._show_attachments()

    def _files(self) -> list[tuple[str, bytes]]:
        """Return the files shown: the kept ones, then the new ones."""
        return [(item.name, item.data) for item in self._stored] + list(
            self._added
        )

    def _show_attachments(self) -> None:
        self.attachment_list.clear()
        for name, data in self._files():
            self.attachment_list.addTopLevelItem(
                QTreeWidgetItem([name, _size_text(len(data))])
            )
        self._update_attachment_buttons()

    def _selected_file(self) -> tuple[str, bytes] | None:
        row = self.attachment_list.currentIndex().row()
        files = self._files()
        return files[row] if 0 <= row < len(files) else None

    def _update_attachment_buttons(self) -> None:
        chosen = self._selected_file() is not None
        self.add_attachment_button.setEnabled(
            len(self._files()) < MAX_ATTACHMENTS
        )
        for button in (
            self.open_attachment_button,
            self.remove_attachment_button,
        ):
            button.setEnabled(chosen)
        # View only what the viewer can show: pictures and text.
        selected = self._selected_file()
        self.view_attachment_button.setEnabled(
            selected is not None and can_preview(selected[1])
        )

    def add_attachment(self) -> None:
        """Choose a file and add it to the list."""
        if len(self._files()) >= MAX_ATTACHMENTS:
            return
        path, _filter = QFileDialog.getOpenFileName(
            self, self.tr("Attach a file")
        )
        if path:
            self.attach_path(Path(path))

    def attach_path(self, path: Path) -> bool:
        """Read a file into the list; say why when it is refused."""
        if len(self._files()) >= MAX_ATTACHMENTS:
            return self._refuse(self.tr("A credential has at most 3 files."))
        try:
            size = path.stat().st_size
            if size > MAX_ATTACHMENT_BYTES:
                return self._refuse(self.tr("The file is larger than 3 MB."))
            if size == 0:
                return self._refuse(self.tr("The file is empty."))
            data = path.read_bytes()
        except OSError:
            return self._refuse(self.tr("The file could not be read."))
        if len(data) > MAX_ATTACHMENT_BYTES:
            return self._refuse(self.tr("The file is larger than 3 MB."))
        self._added.append((path.name, data))
        self._show_attachments()
        return True

    def _refuse(self, text: str) -> bool:
        QMessageBox.warning(self, APP_NAME, text)
        return False

    def view_attachment(self) -> None:
        """Show the selected file inside the application."""
        chosen = self._selected_file()
        if chosen is not None and can_preview(chosen[1]):
            viewer = AttachmentViewer(chosen[0], chosen[1], self)
            viewer.exec()
            viewer.deleteLater()

    def open_attachment(self) -> None:
        """Open the selected file in the program of the computer."""
        chosen = self._selected_file()
        if chosen is None:
            return
        name, data = chosen
        if temp_files.is_executable(name):
            QMessageBox.warning(
                self,
                APP_NAME,
                self.tr(
                    "Programs and scripts are not opened from here. Use "
                    "View, or save the file and open it yourself."
                ),
            )
            return
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr(
                "A decrypted copy of the file goes to a temporary folder "
                "and is removed when you lock the vault or close the "
                "application. Open it?"
            ),
        )
        if answer == QMessageBox.StandardButton.Yes:
            path = temp_files.write_copy(name, data)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def remove_attachment(self) -> None:
        """Take the selected file out of the credential."""
        row = self.attachment_list.currentIndex().row()
        if not 0 <= row < len(self._files()):
            return
        if row < len(self._stored):
            self._removed.append(self._stored.pop(row))
        else:
            del self._added[row - len(self._stored)]
        self._show_attachments()

    def attachment_changes(
        self,
    ) -> tuple[list[tuple[str, bytes]], list[Attachment]]:
        """Return the files to add and the attachments to delete."""
        return list(self._added), list(self._removed)

    def _expires_at(self) -> str:
        """Return the chosen expiry time as stored, or empty for none."""
        if not self.expires.isChecked():
            return ""
        local = self.expires_at.dateTime().toPython().replace(second=0)
        return format_time(local)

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
