"""The Help menu dialogs: keyboard shortcuts and About."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QKeySequenceEdit,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import (
    APP_NAME,
    APP_VERSION,
    REPOSITORY_URL,
    SUPPORT_EMAIL,
    WEBSITE_URL,
)
from my_secure_passwords.ui.icons import app_icon
from my_secure_passwords.ui.shortcuts import DEFAULTS, shortcuts


def _close_button(dialog: QDialog, text: str) -> QDialogButtonBox:
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    close = buttons.button(QDialogButtonBox.StandardButton.Close)
    close.setText(text)
    close.setProperty("tall", True)
    buttons.rejected.connect(dialog.reject)
    return buttons


class ShortcutsDialog(QDialog):
    """List the keyboard shortcuts and let the user change them."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Keyboard shortcuts"))
        self.setMinimumSize(500, 560)
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(
            [self.tr("Action"), self.tr("Shortcut")]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.editors: dict[str, QKeySequenceEdit] = {}
        current = shortcuts.all()
        for name, text in self.names().items():
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(text))
            editor = QKeySequenceEdit(QKeySequence(current[name]))
            editor.setMaximumSequenceLength(1)
            self.editors[name] = editor
            self.table.setCellWidget(row, 1, editor)
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(
            row, 0, QTableWidgetItem(self.tr("Switch between the lists"))
        )
        self.table.setItem(row, 1, QTableWidgetItem("Tab"))
        self.error = QLabel()
        self.error.setObjectName("warning")
        self.error.setWordWrap(True)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.RestoreDefaults
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText(
            self.tr("Save")
        )
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            self.tr("Cancel")
        )
        buttons.button(
            QDialogButtonBox.StandardButton.RestoreDefaults
        ).setText(self.tr("Restore defaults"))
        for button in buttons.buttons():
            button.setProperty("tall", True)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        buttons.button(
            QDialogButtonBox.StandardButton.RestoreDefaults
        ).clicked.connect(self._restore)
        layout = QVBoxLayout(self)
        layout.addWidget(self.table)
        layout.addWidget(self.error)
        layout.addWidget(buttons)

    def names(self) -> dict[str, str]:
        """Return the identifier and the displayed name of each shortcut."""
        return {
            "lock": self.tr("Lock"),
            "new_category": self.tr("New category"),
            "new_credential": self.tr("New credential"),
            "copy_username": self.tr("Copy user name"),
            "copy_password": self.tr("Copy password"),
            "open_url": self.tr("Open URL"),
            "autotype": self.tr("Auto-Type"),
            "ssh_connect": self.tr("Connect with SSH"),
            "search": self.tr("Search credentials"),
            "save": self.tr("Save (in the edit windows)"),
            "cancel": self.tr("Cancel (in the edit windows)"),
            "file_menu": self.tr("File menu"),
            "tools_menu": self.tr("Tools menu"),
            "help_menu": self.tr("Help menu"),
            "manual": self.tr("User manual"),
            "minimize": self.tr("Minimize to the system tray"),
        }

    def keys(self) -> dict[str, str]:
        """Return the key sequences typed in the editors."""
        return {
            name: editor.keySequence().toString()
            for name, editor in self.editors.items()
        }

    def _restore(self) -> None:
        for name, editor in self.editors.items():
            editor.setKeySequence(QKeySequence(DEFAULTS[name]))
        self.error.setText("")

    def _save(self) -> None:
        keys = self.keys()
        values = list(keys.values())
        if "" in values:
            self.error.setText(self.tr("Every action needs a shortcut."))
            return
        if len(set(values)) != len(values):
            self.error.setText(
                self.tr("Two actions cannot use the same shortcut.")
            )
            return
        shortcuts.save(keys)
        self.accept()


class AboutDialog(QDialog):
    """Show the name, version, license and addresses of the application."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("About"))
        self.setMinimumWidth(420)
        logo = QLabel()
        logo.setPixmap(app_icon().pixmap(64, 64))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text = QLabel(
            "<h3 align='center'>{0}</h3><p align='center'>{1}</p>"
            "<p align='center'>{2}<br>{3}</p>"
            "<p align='center'><a href='{4}'>{4}</a><br>"
            "<a href='{5}'>{5}</a><br>"
            "<a href='mailto:{6}'>{6}</a><br><br>"
            "{7}<br></p>".format(
                APP_NAME,
                self.tr("Version {0}").format(APP_VERSION),
                self.tr(
                    "Free software under the GNU General Public License, "
                    "version 3."
                ),
                self.tr("Your data is encrypted with AES-256."),
                WEBSITE_URL,
                REPOSITORY_URL,
                SUPPORT_EMAIL,
                self.tr("Developer: {0}").format("Diego Mendes Rodrigues"),
            )
        )
        self.text.setTextFormat(Qt.TextFormat.RichText)
        self.text.setWordWrap(True)
        self.text.setOpenExternalLinks(True)
        layout = QVBoxLayout(self)
        layout.addWidget(logo)
        layout.addWidget(self.text)
        layout.addWidget(_close_button(self, self.tr("Close")))
