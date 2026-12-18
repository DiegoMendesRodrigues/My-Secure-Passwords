"""Browser integration: switch it on, install it, manage paired browsers."""

import time
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core.errors import SecretStoreError
from my_secure_passwords.ui.browser_bridge_controller import (
    BrowserBridgeController,
)
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.utils import native_host_install


class BrowserDialog(QDialog):
    """The Firefox integration: on or off, files, and paired browsers."""

    def __init__(
        self,
        preferences: Preferences,
        controller: BrowserBridgeController,
        folder: Path,
        apply: Callable[[], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._preferences = preferences
        self._controller = controller
        self._folder = folder
        self._apply = apply
        self.setWindowTitle(self.tr("Browser integration"))
        self.setMinimumWidth(520)
        intro = QLabel(
            self.tr(
                "The Firefox extension asks this application for the "
                "credentials of the page you are on. Your vault stays here, "
                "protected by the master password; the extension keeps no "
                "copy. Every browser must be approved by you first."
            )
        )
        intro.setWordWrap(True)
        self.enabled = QCheckBox(
            self.tr("Let Firefox use my credentials while the vault is open")
        )
        self.enabled.setChecked(preferences.browser())
        self.confirm = QCheckBox(self.tr("Ask me before every fill"))
        self.confirm.setChecked(preferences.browser_confirm_fill())
        self.files = QLabel()
        self.files_button = QPushButton()
        self.files_button.setProperty("tall", True)
        self.files_button.clicked.connect(self._toggle_files)
        files_row = QHBoxLayout()
        files_row.addWidget(self.files, 1)
        files_row.addWidget(self.files_button)
        self.list = QListWidget()
        self.revoke_button = QPushButton(self.tr("Revoke"))
        self.revoke_button.setProperty("tall", True)
        self.revoke_button.clicked.connect(self._revoke)
        self.list.itemSelectionChanged.connect(self._update)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        buttons.button(QDialogButtonBox.StandardButton.Close).setText(
            self.tr("Close")
        )
        buttons.button(QDialogButtonBox.StandardButton.Close).setProperty(
            "tall", True
        )
        layout = QVBoxLayout(self)
        layout.addWidget(intro)
        layout.addWidget(self.enabled)
        layout.addWidget(self.confirm)
        layout.addLayout(files_row)
        layout.addWidget(QLabel(self.tr("Approved browsers")))
        layout.addWidget(self.list)
        layout.addWidget(self.revoke_button, 0, Qt.AlignmentFlag.AlignRight)
        layout.addWidget(buttons)
        self.enabled.toggled.connect(self._changed)
        self.confirm.toggled.connect(self._changed)
        controller.pairings_changed.connect(self._fill)
        self._fill()
        self._update_files()

    def _changed(self) -> None:
        self._preferences.set_browser(self.enabled.isChecked())
        self._preferences.set_browser_confirm_fill(self.confirm.isChecked())
        self._apply()

    def _fill(self) -> None:
        self.list.clear()
        try:
            items = self._controller.pairings()
        except SecretStoreError:  # no credential store on this system
            items = []
        for pairing in items:
            when = time.strftime("%x", time.localtime(pairing.created_at))
            row = QListWidgetItem(
                self.tr("{0} (approved on {1})").format(pairing.name, when)
            )
            row.setData(Qt.ItemDataRole.UserRole, pairing.key_id)
            self.list.addItem(row)
        self._update()

    def _update(self) -> None:
        self.revoke_button.setEnabled(bool(self.list.selectedItems()))

    def _revoke(self) -> None:
        items = self.list.selectedItems()
        if not items:
            return
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr(
                "Revoke this browser? It will have to be approved again "
                "before it can use your credentials."
            ),
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._controller.revoke(items[0].data(Qt.ItemDataRole.UserRole))

    def _update_files(self) -> None:
        if native_host_install.is_installed():
            self.files.setText(self.tr("The connection files are installed."))
            self.files_button.setText(self.tr("Remove"))
        else:
            self.files.setText(
                self.tr("The connection files are not installed.")
            )
            self.files_button.setText(self.tr("Install"))

    def _toggle_files(self) -> None:
        try:
            if native_host_install.is_installed():
                native_host_install.uninstall(self._folder)
            else:
                native_host_install.install(self._folder)
        except native_host_install.InstallError:
            QMessageBox.warning(
                self,
                APP_NAME,
                self.tr("The connection files could not be changed."),
            )
        self._update_files()
