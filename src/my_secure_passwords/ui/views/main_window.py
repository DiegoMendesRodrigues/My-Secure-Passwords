"""Main screen: categories on the left, credentials on the right."""

import uuid
from collections.abc import Callable

from PySide6.QtCore import QPoint, QSize, Qt, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDesktopServices,
    QKeySequence,
)
from PySide6.QtWidgets import (
    QDialog,
    QHeaderView,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSplitter,
    QToolBar,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core.credential_store import (
    CredentialStore,
    KeyringCredentialStore,
)
from my_secure_passwords.core.errors import SecretStoreError, VaultError
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService, sort_key
from my_secure_passwords.models.entities import Category, Credential
from my_secure_passwords.models.remote_repository import RemoteRepository
from my_secure_passwords.ui.components.toast import show_toast
from my_secure_passwords.ui.icons import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    icon,
    menu_icon,
)
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.theme import theme
from my_secure_passwords.ui.views import transfer, web_service
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.password_dialog import ChangePasswordDialog
from my_secure_passwords.utils.clipboard import SecretClipboard
from my_secure_passwords.utils.urls import web_url

_ROLE = Qt.ItemDataRole.UserRole


class MainWindow(QMainWindow):
    """Browse and edit an unlocked vault."""

    closed = Signal()
    vault_moved = Signal(object)

    def __init__(
        self,
        session: Session,
        clipboard: SecretClipboard,
        parent: QWidget | None = None,
        *,
        secrets: CredentialStore | None = None,
    ) -> None:
        super().__init__(parent)
        self._secrets = secrets
        self._session = session
        self._clipboard = clipboard
        self._categories: dict[uuid.UUID, Category] = {}
        self._credentials: dict[uuid.UUID, Credential] = {}
        self.setWindowTitle(APP_NAME)
        self.resize(960, 600)

        self.category_tree = QTreeWidget()
        self.category_tree.setHeaderLabels([self.tr("Categories")])
        self.category_tree.setExpandsOnDoubleClick(False)
        self.credential_list = QTreeWidget()
        self.credential_list.setHeaderLabels(
            [self.tr("Name"), self.tr("User name"), self.tr("URL")]
        )
        self.credential_list.setRootIsDecorated(False)
        self.credential_list.header().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        for tree, menu, area_menu in (
            (
                self.category_tree,
                self.category_menu,
                self.category_area_menu,
            ),
            (
                self.credential_list,
                self.credential_menu,
                self.credential_area_menu,
            ),
        ):
            tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            tree.customContextMenuRequested.connect(
                lambda pos, t=tree, m=menu, a=area_menu: self._popup(
                    t, m, a, pos
                )
            )
        self.category_tree.currentItemChanged.connect(
            lambda *_: self.reload_credentials()
        )
        self.category_tree.itemDoubleClicked.connect(
            lambda *_: self.edit_category()
        )
        self.credential_list.itemDoubleClicked.connect(
            lambda *_: self.edit_credential()
        )

        splitter = QSplitter()
        splitter.addWidget(self.category_tree)
        splitter.addWidget(self.credential_list)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([260, 700])
        self.setCentralWidget(splitter)

        toolbar = QToolBar()
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(18, 18))
        self.addToolBar(toolbar)
        self.toolbar = toolbar
        self.new_category_action = self._action(
            self.tr("New category"),
            self.new_category,
            "Ctrl+Shift+N",
            "folder-plus",
        )
        self.new_credential_action = self._action(
            self.tr("New credential"),
            self.new_credential,
            "Ctrl+N",
            "user-round-plus",
        )
        self.lock_action = self._action(
            self.tr("Lock"), session.lock, "Ctrl+L", "lock"
        )
        self.password_action = self._action(
            self.tr("Change master password"),
            self.change_password,
            icon_name="rotate-ccw-key",
        )
        toolbar.addAction(self.new_category_action)
        toolbar.addAction(self.new_credential_action)
        spacer = QWidget()
        spacer.setObjectName("spacer")
        spacer.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        toolbar.addWidget(spacer)
        toolbar.addAction(self.lock_action)
        toolbar.addAction(self.password_action)
        file_menu = self.menuBar().addMenu(self.tr("File"))
        self.import_action = file_menu.addAction(
            self.tr("Import credentials…"), self.import_credentials
        )
        self.export_action = file_menu.addAction(
            self.tr("Export credentials…"), self.export_credentials
        )
        file_menu.addSeparator()
        self.backup_action = file_menu.addAction(
            self.tr("Back up the vault…"), self.backup_vault
        )
        file_menu.addSeparator()
        remote = isinstance(self._session.service.repository, RemoteRepository)
        self.move_action = file_menu.addAction(
            self.tr("Move the vault to a local file…")
            if remote
            else self.tr("Move the vault to the web service…"),
            self.move_vault,
        )
        self._menu_icons = {
            self.move_action: "hard-drive" if remote else "cloud",
            self.import_action: "file-down",
            self.export_action: "file-up",
            self.backup_action: "hard-drive-download",
        }
        self._set_menu_icons()
        theme.changed.connect(self._theme_changed)
        self.reload()

    def _theme_changed(self) -> None:
        """Redraw the icons, whose color follows the theme."""
        self._set_menu_icons()
        self.reload()

    def _set_menu_icons(self) -> None:
        """Give the File menu items icons in the color of the menu text."""
        for action, name in self._menu_icons.items():
            action.setIcon(menu_icon(name))

    # Data

    def reload(self, select: uuid.UUID | None = None) -> None:
        """Read the categories again, keeping or setting the selection."""
        service = self._session.service
        if service is None:
            return
        current = self.current_category()
        select = select or (current.id if current else None)
        try:
            categories = service.categories()
        except VaultError as error:
            self._report(error)
            return
        self._categories = {item.id: item for item in categories}
        self.category_tree.blockSignals(True)
        self.category_tree.clear()
        nodes: dict[uuid.UUID, QTreeWidgetItem] = {}
        # Roots first; the sort is stable, so names stay in order.
        for category in sorted(
            categories, key=lambda item: item.parent_id is not None
        ):
            node = QTreeWidgetItem([category.name])
            node.setIcon(0, icon(category.icon))
            node.setData(0, _ROLE, str(category.id))
            if category.parent_id is None:
                self.category_tree.addTopLevelItem(node)
            else:
                nodes[category.parent_id].addChild(node)
            nodes[category.id] = node
        self.category_tree.expandAll()
        if nodes:
            fallback = self.category_tree.topLevelItem(0)
            self.category_tree.setCurrentItem(nodes.get(select, fallback))
        self.category_tree.blockSignals(False)
        self.reload_credentials()

    def reload_credentials(self) -> None:
        """Show the credentials of the selected category."""
        service = self._session.service
        category = self.current_category()
        current = self.current_credential()
        self.credential_list.clear()
        self._credentials = {}
        self.new_credential_action.setEnabled(category is not None)
        if service is None or category is None:
            return
        try:
            credentials = service.credentials(category.id)
        except VaultError as error:
            self._report(error)
            return
        for credential in credentials:
            self._credentials[credential.id] = credential
            row = QTreeWidgetItem(
                [credential.name, credential.username, credential.url]
            )
            row.setIcon(0, icon(credential.icon))
            row.setData(0, _ROLE, str(credential.id))
            self.credential_list.addTopLevelItem(row)
            if current is not None and current.id == credential.id:
                self.credential_list.setCurrentItem(row)

    def wipe(self) -> None:
        """Remove every decrypted value from the window."""
        self.category_tree.blockSignals(True)
        self.category_tree.clear()
        self.credential_list.clear()
        self._categories = {}
        self._credentials = {}

    def current_category(self) -> Category | None:
        """Return the selected category."""
        item = self.category_tree.currentItem()
        if item is None:
            return None
        return self._categories.get(uuid.UUID(item.data(0, _ROLE)))

    def current_credential(self) -> Credential | None:
        """Return the selected credential."""
        item = self.credential_list.currentItem()
        if item is None:
            return None
        return self._credentials.get(uuid.UUID(item.data(0, _ROLE)))

    # Menus

    def category_menu(self) -> QMenu:
        """Build the context menu of a category."""
        menu = QMenu(self)
        menu.addAction(self.tr("Edit"), self.edit_category)
        menu.addAction(self.tr("Duplicate"), self.duplicate_category)
        delete = menu.addAction(self.tr("Delete"), self.delete_category)
        delete.setEnabled(self._can_delete_category())
        menu.addSeparator()
        menu.addAction(self.tr("New category"), self.new_category)
        return menu

    def category_area_menu(self) -> QMenu:
        """Build the menu of the empty part of the category list."""
        menu = QMenu(self)
        menu.addAction(self.tr("New category"), self.new_category)
        return menu

    def credential_area_menu(self) -> QMenu:
        """Build the menu of the empty part of the credential list."""
        menu = QMenu(self)
        action = menu.addAction(self.tr("New credential"), self.new_credential)
        action.setEnabled(self.current_category() is not None)
        return menu

    def _can_delete_category(self) -> bool:
        """Tell whether the selected category is empty."""
        service = self._session.service
        category = self.current_category()
        if service is None or category is None:
            return False
        return not service.has_children(category.id)

    def credential_menu(self) -> QMenu:
        """Build the context menu of a credential."""
        menu = QMenu(self)
        menu.addAction(self.tr("Copy user name"), self.copy_username)
        menu.addAction(self.tr("Copy password"), self.copy_password)
        open_url = menu.addAction(self.tr("Open URL"), self.open_url)
        credential = self.current_credential()
        open_url.setEnabled(
            credential is not None and web_url(credential.url) is not None
        )
        menu.addSeparator()
        menu.addAction(self.tr("Edit"), self.edit_credential)
        menu.addAction(self.tr("Duplicate"), self.duplicate_credential)
        menu.addAction(self.tr("Delete"), self.delete_credential)
        menu.addSeparator()
        menu.addAction(self.tr("New credential"), self.new_credential)
        return menu

    def _popup(
        self,
        tree: QTreeWidget,
        build: Callable[[], QMenu],
        build_area: Callable[[], QMenu],
        position: QPoint,
    ) -> None:
        item = tree.itemAt(position)
        if item is None:
            build = build_area
        else:
            tree.setCurrentItem(item)
        build().exec(tree.viewport().mapToGlobal(position))

    # Categories

    def new_category(self) -> None:
        """Create a category."""
        draft = Category(uuid.uuid4(), "", DEFAULT_CATEGORY_ICON)
        self._edit_category_dialog(draft)

    def edit_category(self) -> None:
        """Edit the selected category."""
        category = self.current_category()
        if category is not None:
            self._edit_category_dialog(category)

    def duplicate_category(self) -> None:
        """Copy the name and icon of the selected category."""
        category = self.current_category()
        if category is not None:
            self._apply(lambda s: s.duplicate_category(category).id)

    def delete_category(self) -> None:
        """Delete the selected category if it is empty."""
        category = self.current_category()
        if category is not None and self.confirm(category.name):
            self._apply(lambda s: s.delete_category(category))

    def _edit_category_dialog(self, category: Category) -> None:
        roots = [c for c in self._categories.values() if c.parent_id is None]
        has_children = any(
            c.parent_id == category.id for c in self._categories.values()
        )
        dialog = CategoryDialog(category, roots, has_children, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            result = dialog.result_category()
            self._apply(lambda s: s.save_category(result).id)
        dialog.deleteLater()

    # Credentials

    def new_credential(self) -> None:
        """Create a credential in the selected category."""
        category = self.current_category()
        if category is not None:
            draft = Credential(
                uuid.uuid4(), category.id, "", DEFAULT_CREDENTIAL_ICON
            )
            self._edit_credential_dialog(draft)

    def edit_credential(self) -> None:
        """Edit the selected credential."""
        credential = self.current_credential()
        if credential is not None:
            self._edit_credential_dialog(credential)

    def duplicate_credential(self) -> None:
        """Copy the selected credential."""
        credential = self.current_credential()
        if credential is not None:
            self._apply(
                lambda s: s.duplicate_credential(credential).category_id
            )

    def delete_credential(self) -> None:
        """Delete the selected credential."""
        credential = self.current_credential()
        if credential is not None and self.confirm(credential.name):
            self._apply(lambda s: s.delete_credential(credential))

    def copy_username(self) -> None:
        """Copy the user name of the selected credential."""
        credential = self.current_credential()
        if credential is not None and not self._session.check():
            self._clipboard.copy(credential.username)
            show_toast(self, self.tr("Copied"))

    def copy_password(self) -> None:
        """Copy the password of the selected credential."""
        credential = self.current_credential()
        if credential is not None and not self._session.check():
            self._clipboard.copy(credential.password)
            show_toast(self, self.tr("Copied"))

    def open_url(self) -> None:
        """Open the address of the selected credential."""
        credential = self.current_credential()
        if credential is None:
            return
        url = web_url(credential.url)
        if url is None:
            self.warn(self.tr("This credential has no valid web address."))
        else:
            QDesktopServices.openUrl(QUrl(url))

    def _edit_credential_dialog(self, credential: Credential) -> None:
        dialog = CredentialDialog(
            credential,
            self._category_labels(),
            self,
            clipboard=self._clipboard,
        )
        if dialog.exec() == QDialog.DialogCode.Accepted:
            result = dialog.result_credential()
            self._apply(lambda s: s.save_credential(result).category_id)
        dialog.deleteLater()

    def _category_labels(self) -> list[tuple[uuid.UUID, str]]:
        labels = []
        for item in self._categories.values():
            parent = self._categories.get(item.parent_id)
            label = f"{parent.name} / {item.name}" if parent else item.name
            labels.append((item.id, label))
        return sorted(labels, key=lambda pair: sort_key(pair[1]))

    # Vault

    def change_password(self) -> None:
        """Ask for a new master password."""
        dialog = ChangePasswordDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            current, new = dialog.current.text(), dialog.new.text()
            self._apply(lambda s: s.change_password(current, new))
        dialog.deleteLater()

    def import_credentials(self) -> None:
        """Add the credentials of a CSV or XLSX file."""
        service = self._session.service
        if service is not None:
            transfer.import_credentials(self, service)
            self.reload()

    def export_credentials(self) -> None:
        """Write the credentials to a CSV or XLSX file, in clear text."""
        service = self._session.service
        if service is not None:
            transfer.export_credentials(self, service)

    def move_vault(self) -> None:
        """Move the vault between a local file and the web service."""
        service = self._session.service
        if service is None:
            return
        if isinstance(service.repository, RemoteRepository):
            result = web_service.move_to_local(self, service)
        else:
            try:
                secrets = self._secrets or KeyringCredentialStore()
            except SecretStoreError as error:
                self._report(error)
                return
            result = web_service.move_to_service(self, service, secrets)
        if result is not None:
            self.vault_moved.emit(result)

    def backup_vault(self) -> None:
        """Save an encrypted backup of the whole vault."""
        service = self._session.service
        if service is not None:
            transfer.backup_vault(self, service)

    # Helpers

    def _apply(
        self, operation: Callable[[VaultService], uuid.UUID | None]
    ) -> None:
        """Run a change, report its error and show the new state."""
        service = self._session.service
        if service is None:
            return
        select = None
        try:
            select = operation(service)
        except VaultError as error:
            self._report(error)
        self.reload(select)

    def _report(self, error: Exception) -> None:
        self.warn(describe(error))

    def warn(self, text: str) -> None:
        """Show a warning."""
        QMessageBox.warning(self, APP_NAME, text)

    def confirm(self, name: str) -> bool:
        """Ask before deleting."""
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr('Delete "{0}"? This cannot be undone.').format(name),
        )
        return answer == QMessageBox.StandardButton.Yes

    def _action(
        self,
        text: str,
        slot: Callable[[], None],
        shortcut: str = "",
        icon_name: str = "",
    ) -> QAction:
        """Create a toolbar action; its text is shown on mouse over."""
        action = QAction(text, self)
        action.setToolTip(text)
        if icon_name:
            action.setIcon(icon(icon_name, "#ffffff"))
        action.triggered.connect(lambda *_: slot())
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        return action

    def closeEvent(self, event: QCloseEvent) -> None:
        """Tell the controller that the user closed the application."""
        super().closeEvent(event)
        self.closed.emit()
