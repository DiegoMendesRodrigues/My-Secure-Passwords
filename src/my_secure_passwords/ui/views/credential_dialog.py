"""Dialog to create or edit a credential."""

import dataclasses
import uuid
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QCoreApplication, QDateTime, QLocale, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QIntValidator, QKeySequence
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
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
from my_secure_passwords.core import site_match, structures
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
# The rows below the fields of the structure start here, leaving room for
# as many fields as a structure can have.
_FIELDS_ROW = 4
_TOP = Qt.AlignmentFlag.AlignTop
_BOTTOM_ROW = 30


def _tr(text: str) -> str:
    """Translate a label of the catalog of structures."""
    return QCoreApplication.translate(structures.CONTEXT, text)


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
        self.setMinimumWidth(820)
        # Compact rows: the style sheet trims the padding of the fields.
        self.setProperty("dense", True)
        self._inputs: dict[str, QLineEdit | QPlainTextEdit] = {}
        self._dynamic: list[QWidget] = []
        self._chain: list[QWidget] = []
        self._copy_buttons: list[tuple[QToolButton, str]] = []
        self.url: QLineEdit | None = None
        self.username: QLineEdit | None = None
        self.password: QLineEdit | None = None
        self.show_button: QPushButton | None = None
        self.generate_button: QPushButton | None = None
        self.strength: StrengthBar | None = None
        self.open_url_button: QToolButton | None = None
        self.copy_username_button: QToolButton | None = None
        self.copy_password_button: QToolButton | None = None
        # The values of every field the user has seen, by key, so that
        # switching the structure back and forth keeps what was typed.
        self._values: dict[str, str] = {
            "url": credential.url,
            "username": credential.username,
            "password": credential.password,
            **credential.fields,
        }
        self._kind = (
            credential.kind
            if structures.is_known(credential.kind)
            else structures.DEFAULT_KIND
        )
        self.category = QComboBox()
        for category_id, label in categories:
            self.category.addItem(label, str(category_id))
        self.category.setCurrentIndex(
            self.category.findData(str(credential.category_id))
        )
        self.info_type = QComboBox()
        for item in structures.TYPES:
            self.info_type.addItem(_tr(item.label), item.key)
        self.info_type.setCurrentIndex(
            self.info_type.findData(
                structures.structure(self._kind).information_type
            )
        )
        self.structure = QComboBox()
        self._fill_structures(self._kind)
        self.info_type.currentIndexChanged.connect(self._type_changed)
        self.structure.currentIndexChanged.connect(self._structure_changed)
        self.name = QLineEdit(credential.name)
        self.description = QPlainTextEdit(credential.description)
        self.description.setFixedHeight(self._text_height())
        self.description.setTabChangesFocus(True)
        self.icons = IconPicker(credential.icon)
        self.icons.setFixedHeight(104)
        # Extra sites for the browser extension (see core.site_match).
        self.sites = QPlainTextEdit(
            "\n".join(site_match.split_sites(credential.sites))
        )
        self.sites.setFixedHeight(52)
        self.sites.setTabChangesFocus(True)
        self.sites.setPlaceholderText(
            self.tr("One site per line, such as login.example.com")
        )
        self.site_exact = QCheckBox(
            self.tr("Fill only on the exact host of the address")
        )
        self.site_exact.setChecked(
            credential.site_match == site_match.MATCH_HOST
        )
        self._sites_box = QWidget()
        sites_layout = QVBoxLayout(self._sites_box)
        sites_layout.setContentsMargins(0, 0, 0, 0)
        sites_layout.setSpacing(4)
        sites_layout.addWidget(self.sites)
        sites_layout.addWidget(self.site_exact)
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
        self._cancel = cancel
        self.name.textChanged.connect(lambda *_: self._validate())

        grid = QGridLayout(self)
        self._grid = grid
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(6)
        self._wide(0, self.tr("Information type") + " *", self.info_type)
        self._wide(1, self.tr("Credential structure") + " *", self.structure)
        self._pair(2, 0, self.tr("Name") + " *", self.name)
        self._pair(2, 2, self.tr("Category"), self.category)
        self._wide(3, self.tr("Description"), self.description)
        self._build_fields()
        self._build_attachments()
        self._wide(_BOTTOM_ROW, self.tr("Attachments"), self._attachment_box)
        expiry_row = QWidget()
        expiry_layout = QHBoxLayout(expiry_row)
        expiry_layout.setContentsMargins(0, 0, 0, 0)
        expiry_layout.addWidget(self.expires)
        expiry_layout.addWidget(self.expires_at, 1)
        self._wide(_BOTTOM_ROW + 1, self.tr("Expiration"), expiry_row)
        self._sites_label = self._label(self.tr("Browser sites"))
        grid.addWidget(self._sites_label, _BOTTOM_ROW + 2, 0, _TOP)
        grid.addWidget(self._sites_box, _BOTTOM_ROW + 2, 1, 1, 3, _TOP)
        self._wide(_BOTTOM_ROW + 3, self.tr("Icon"), self.icons)
        # Spare height goes above the buttons, never between the rows.
        grid.setRowStretch(_BOTTOM_ROW + 4, 1)
        grid.addWidget(buttons, _BOTTOM_ROW + 5, 0, 1, 4)
        self._show_sites()
        self._order_tabs()
        self._validate()

    def _pair(self, row: int, column: int, text: str, widget: QWidget) -> None:
        """Place a label and its field side by side."""
        self._grid.addWidget(self._label(text), row, column, _TOP)
        self._grid.addWidget(widget, row, column + 1, _TOP)

    def _wide(self, row: int, text: str, widget: QWidget) -> None:
        """Place a label and a field that takes the rest of the row."""
        self._grid.addWidget(self._label(text), row, 0, _TOP)
        self._grid.addWidget(widget, row, 1, 1, 3, _TOP)

    @staticmethod
    def _label(text: str) -> QLabel:
        """Create a label that lines up with the first line of its field."""
        label = QLabel(text)
        label.setContentsMargins(0, 5, 0, 0)
        return label

    # Information type and structure

    def _fill_structures(self, kind: str | None) -> None:
        """List the structures of the chosen type and select one."""
        type_key = self.info_type.currentData()
        self.structure.blockSignals(True)
        self.structure.clear()
        for item in structures.structures_of(type_key):
            self.structure.addItem(_tr(item.label), item.kind)
        self.structure.setCurrentIndex(max(self.structure.findData(kind), 0))
        self.structure.blockSignals(False)

    def _type_changed(self) -> None:
        """Offer the structures of the new type and show the first one."""
        self._fill_structures(None)
        self._structure_changed()

    def _text_height(self) -> int:
        """Return the height of a text area for the current structure."""
        extra = structures.structure(self._kind).extra_lines
        return 56 + extra * self.fontMetrics().lineSpacing()

    def _structure_changed(self) -> None:
        """Rebuild the fields for the chosen structure."""
        self._collect()
        self._kind = str(self.structure.currentData())
        self.description.setFixedHeight(self._text_height())
        self._build_fields()
        self._show_sites()
        self._order_tabs()
        self._validate()

    def _show_sites(self) -> None:
        """Offer the browser sites only where there is a password."""
        shown = "password" in structures.field_keys(self._kind)
        self._sites_label.setVisible(shown)
        self._sites_box.setVisible(shown)

    def current_kind(self) -> str:
        """Return the chosen credential structure."""
        return self._kind

    def _collect(self) -> None:
        """Remember what is typed in the fields that are shown."""
        for key in self._inputs:
            self._values[key] = self._text(key)

    def _text(self, key: str) -> str:
        """Return what is typed in a field, or nothing if it is not shown."""
        widget = self._inputs.get(key)
        if isinstance(widget, QPlainTextEdit):
            return widget.toPlainText()
        return widget.text() if widget is not None else ""

    # The fields of the structure

    def _build_fields(self) -> None:
        """Create the fields of the current structure, two to a row."""
        for widget in self._dynamic:
            self._grid.removeWidget(widget)
            # Hidden first: a visible widget without a parent would flash
            # as a window of its own until it is deleted.
            widget.hide()
            widget.setParent(None)
            widget.deleteLater()
        self._dynamic.clear()
        self._inputs.clear()
        self._copy_buttons.clear()
        self._chain.clear()
        self.url = self.username = self.password = None
        self.show_button = self.generate_button = self.strength = None
        self.open_url_button = None
        self.copy_username_button = self.copy_password_button = None
        row = _FIELDS_ROW
        for line in self._lines(structures.structure(self._kind).fields):
            for index, item in enumerate(line):
                label = self._label(
                    _tr(item.label) + (" *" if item.required else "")
                )
                cell = self._field_cell(item)
                if len(line) == 1:
                    # A line of its own: the field takes the whole width.
                    self._grid.addWidget(label, row, 0, _TOP)
                    self._grid.addWidget(cell, row, 1, 1, 3, _TOP)
                else:
                    self._grid.addWidget(label, row, 2 * index, _TOP)
                    self._grid.addWidget(cell, row, 2 * index + 1, _TOP)
                self._dynamic += [label, cell]
            row += 1
        self._update_buttons()
        # The form shrinks back when the new structure needs less room.
        self._grid.invalidate()
        self.adjustSize()

    @staticmethod
    def _lines(
        fields: tuple[structures.Field, ...],
    ) -> list[list[structures.Field]]:
        """Arrange the fields in lines of one or two.

        The address and the long texts take a line each; the user name and
        the password share one; the rest go two to a line in order.
        """
        lines: list[list[structures.Field]] = []
        pending: list[structures.Field] = []
        index = 0
        while index < len(fields):
            item = fields[index]
            following = fields[index + 1 : index + 2]
            if item.kind != structures.TEXT or item.key == "url" or item.wide:
                if pending:
                    lines.append(pending)
                    pending = []
                lines.append([item])
            elif (
                item.key == "username"
                and following
                and following[0].key == "password"
            ):
                if pending:
                    lines.append(pending)
                    pending = []
                lines.append([item, following[0]])
                index += 1
            else:
                pending.append(item)
                if len(pending) == 2:
                    lines.append(pending)
                    pending = []
            index += 1
        if pending:
            lines.append(pending)
        return lines

    def _field_cell(self, item: structures.Field) -> QWidget:
        """Create the input of a field with the buttons that go with it."""
        text = self._values.get(item.key, "")
        if item.kind == structures.MULTILINE:
            area = QPlainTextEdit(text)
            area.setFixedHeight(self._text_height())
            area.setTabChangesFocus(True)
            area.textChanged.connect(self._on_field_changed)
            self._inputs[item.key] = area
            self._chain.append(area)
            return area
        edit = QLineEdit(text or URL_PREFIX if item.kind == "url" else text)
        if item.key == "port":
            edit.setValidator(QIntValidator(1, 65535, edit))
            edit.setPlaceholderText("22")
        edit.textChanged.connect(self._on_field_changed)
        self._inputs[item.key] = edit
        self._chain.append(edit)
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addWidget(edit, 1)
        if item.key == "url":
            edit.textEdited.connect(self._drop_doubled_prefix)
            self.url = edit
        elif item.key == "username":
            self.username = edit
        elif item.key == "password":
            self.password = edit
        buttons: list[QWidget] = []
        if item.secret and item.kind != structures.MULTILINE:
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            show = QPushButton()
            self._describe_show_button(show, False)
            show.setCheckable(True)
            show.toggled.connect(
                lambda visible, e=edit, b=show: self._toggle_echo(
                    e, b, visible
                )
            )
            buttons.append(show)
            if item.key == "password":
                self.show_button = show
        if item.key == "password":
            generate = QPushButton()
            self._describe(generate, "settings", self.tr("Generate"))
            generate.clicked.connect(lambda *_: self._generate())
            buttons.append(generate)
            self.generate_button = generate
        if item.kind == "url":
            self.open_url_button = self._icon_button(
                "external-link", self.tr("Open in browser"), self._open_url
            )
            buttons.append(self.open_url_button)
        else:
            tip = (
                self.tr("Copy user name")
                if item.key == "username"
                else self.tr("Copy password")
                if item.key == "password"
                else self.tr("Copy")
            )
            copy = self._icon_button("copy", tip, lambda e=edit: self._copy(e))
            self._copy_buttons.append((copy, item.key))
            buttons.append(copy)
            if item.key == "username":
                self.copy_username_button = copy
            elif item.key == "password":
                self.copy_password_button = copy
        for button in buttons:
            if isinstance(button, QPushButton):
                button.setAutoDefault(False)
            button.setFixedSize(34, 26)
            layout.addWidget(button)
            self._chain.append(button)
        if item.key == "password":
            self.strength = StrengthBar()
            self.strength.set_password(text)
            edit.textChanged.connect(self.strength.set_password)
            holder = QWidget()
            column = QVBoxLayout(holder)
            column.setContentsMargins(0, 0, 0, 0)
            column.setSpacing(2)
            column.addWidget(row)
            column.addWidget(self.strength)
            return holder
        return row

    def _on_field_changed(self, *_: object) -> None:
        self._update_buttons()
        self._validate()

    def _order_tabs(self) -> None:
        """Make Tab follow the order on the screen."""
        order: list[QWidget] = [
            self.info_type,
            self.structure,
            self.category,
            self.name,
            self.description,
            *self._chain,
            self.attachment_list,
            self.add_attachment_button,
            self.view_attachment_button,
            self.open_attachment_button,
            self.remove_attachment_button,
            self.expires,
            self.expires_at,
            self.sites,
            self.site_exact,
            self.icons,
            self._save,
            self._cancel,
        ]
        for first, second in zip(order, order[1:], strict=False):
            QWidget.setTabOrder(first, second)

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
        shown = structures.structure(self._kind).fields
        extra = {
            item.key: self._text(item.key)
            for item in shown
            if item.key not in structures.CORE_KEYS and self._text(item.key)
        }
        return dataclasses.replace(
            self._credential,
            category_id=uuid.UUID(self.category.currentData()),
            name=self.name.text().strip(),
            description=self.description.toPlainText(),
            url=self._url(),
            username=self._text("username"),
            password=self._text("password"),
            icon=self.icons.selected_icon(),
            expires_at=self._expires_at(),
            kind=self._kind,
            fields=extra,
            **self._site_values(),
        )

    def _site_values(self) -> dict[str, str]:
        """Return the browser sites, or what was stored if they are hidden."""
        if "password" not in structures.field_keys(self._kind):
            return {
                "sites": self._credential.sites,
                "site_match": self._credential.site_match,
            }
        return {
            "sites": site_match.join_sites(
                self.sites.toPlainText().splitlines()
            ),
            "site_match": (
                site_match.MATCH_HOST
                if self.site_exact.isChecked()
                else site_match.MATCH_DOMAIN
            ),
        }

    # Attachments

    def _build_attachments(self) -> None:
        """Create the list of files and its buttons."""
        self.attachment_list = QTreeWidget()
        self.attachment_list.setObjectName("attachmentList")
        self.attachment_list.setRootIsDecorated(False)
        self.attachment_list.setHeaderLabels(
            [self.tr("File"), self.tr("Size")]
        )
        self.attachment_list.setFixedHeight(94)
        header = self.attachment_list.header()
        header.setStretchLastSection(False)
        # Tall enough for the tails of letters such as q and g.
        header.setFixedHeight(header.fontMetrics().height() + 10)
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
        # View only what the viewer can show (see attachment_viewer).
        selected = self._selected_file()
        self.view_attachment_button.setEnabled(
            selected is not None and can_preview(selected[1], selected[0])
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
        if chosen is not None and can_preview(chosen[1], chosen[0]):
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
        files = self._files()
        if not 0 <= row < len(files):
            return
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr('Remove "{0}" from the credential?').format(files[row][0]),
        )
        if answer != QMessageBox.StandardButton.Yes:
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
        text = self._text("url").strip()
        return "" if text == URL_PREFIX else text

    def _drop_doubled_prefix(self, text: str) -> None:
        """Clean an address pasted after the prefilled prefix."""
        if self.url is None:
            return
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

    def _update_buttons(self) -> None:
        can_copy = self._clipboard is not None
        for button, key in self._copy_buttons:
            button.setEnabled(can_copy and bool(self._text(key)))
        if self.open_url_button is not None:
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
        """The name and the required fields of the structure are filled."""
        complete = bool(self.name.text().strip())
        for item in structures.structure(self._kind).fields:
            if item.required:
                text = self._text(item.key)
                complete = complete and bool(
                    text if item.secret else text.strip()
                )
        self._save.setEnabled(complete)

    def _toggle_echo(
        self, edit: QLineEdit, button: QPushButton, visible: bool
    ) -> None:
        edit.setEchoMode(
            QLineEdit.EchoMode.Normal
            if visible
            else QLineEdit.EchoMode.Password
        )
        self._describe_show_button(button, visible)

    def _describe_show_button(
        self, button: QPushButton, visible: bool
    ) -> None:
        if visible:
            self._describe(button, "eye-off", self.tr("Hide"))
        else:
            self._describe(button, "eye", self.tr("Show"))

    @staticmethod
    def _describe(button, name: str, tip: str) -> None:
        """Give an icon-only button its drawing and its name."""
        button.setIcon(icon(name, "#ffffff"))
        button.setToolTip(tip)
        button.setAccessibleName(tip)

    def _generate(self) -> None:
        dialog = GeneratorDialog(self)
        if (
            dialog.exec() == QDialog.DialogCode.Accepted
            and self.password is not None
        ):
            self.password.setText(dialog.password())
