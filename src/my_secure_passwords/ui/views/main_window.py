"""Main screen: categories on the left, credentials on the right."""

import uuid
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import (
    QCoreApplication,
    QEvent,
    QObject,
    QPoint,
    QSize,
    QStandardPaths,
    Qt,
    QTimer,
    QUrl,
    Signal,
)
from PySide6.QtGui import (
    QAction,
    QBrush,
    QCloseEvent,
    QColor,
    QDesktopServices,
    QKeySequence,
    QPalette,
    QShortcut,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressDialog,
    QSizePolicy,
    QSplitter,
    QStyledItemDelegate,
    QSystemTrayIcon,
    QToolBar,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import (
    APP_NAME,
    WEBSITE_URL,
    default_vault_path,
)
from my_secure_passwords.core import (
    audit,
    breach,
    ssh_agent,
    ssh_session,
    structures,
    updates,
)
from my_secure_passwords.core.credential_store import (
    CredentialStore,
    KeyringCredentialStore,
)
from my_secure_passwords.core.errors import SecretStoreError, VaultError
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService, sort_key
from my_secure_passwords.models.entities import (
    Attachment,
    Category,
    Credential,
)
from my_secure_passwords.models.remote_repository import RemoteRepository
from my_secure_passwords.ui.browser_bridge_controller import (
    BrowserBridgeController,
)
from my_secure_passwords.ui.components.busy import BusyNotice, busy
from my_secure_passwords.ui.components.toast import show_toast
from my_secure_passwords.ui.icons import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    app_icon,
    icon,
    menu_icon,
)
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.shortcuts import shortcuts
from my_secure_passwords.ui.ssh_agent_controller import SshAgentController
from my_secure_passwords.ui.theme import colors, theme
from my_secure_passwords.ui.views import transfer, web_service
from my_secure_passwords.ui.views.audit_dialog import AuditDialog
from my_secure_passwords.ui.views.breach_dialogs import (
    BreachHistoryDialog,
    BreachReportDialog,
)
from my_secure_passwords.ui.views.browser_dialog import BrowserDialog
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.help_dialogs import (
    AboutDialog,
    ManualDialog,
    ShortcutsDialog,
    UpdateNotice,
)
from my_secure_passwords.ui.views.password_dialog import ChangePasswordDialog
from my_secure_passwords.ui.views.preferences_dialog import PreferencesDialog
from my_secure_passwords.ui.views.ssh_terminal_window import SshTerminalWindow
from my_secure_passwords.ui.views.trash_dialog import TrashDialog
from my_secure_passwords.utils import agent_channel, autotype
from my_secure_passwords.utils.clipboard import SecretClipboard
from my_secure_passwords.utils.urls import web_url

_ROLE = Qt.ItemDataRole.UserRole
_CATEGORY_COLUMN = 4
# Time to switch to the target window before Auto-Type starts typing.
AUTOTYPE_DELAY_MS = 6000


class _ExpiryDelegate(QStyledItemDelegate):
    """Keep the text of an expired credential red, even when selected."""

    def initStyleOption(self, option, index) -> None:
        """Take the text color of the item for the selected state too."""
        super().initStyleOption(option, index)
        brush = index.data(Qt.ItemDataRole.ForegroundRole)
        color = (
            brush.color()
            if isinstance(brush, QBrush)
            and brush.style() != Qt.BrushStyle.NoBrush
            else QColor(colors()["fg"])
        )
        for group in (
            QPalette.ColorGroup.Active,
            QPalette.ColorGroup.Inactive,
        ):
            option.palette.setColor(
                group, QPalette.ColorRole.HighlightedText, color
            )


def session_credentials(session: Session) -> Callable[[], list[Credential]]:
    """Return a function that reads the credentials of an open session."""

    def read() -> list[Credential]:
        service = session.service
        return [] if service is None else service.all_credentials()

    return read


def _structure_label(credential: Credential) -> str:
    """Return the translated name of the structure of a credential."""
    return QCoreApplication.translate(
        structures.CONTEXT, structures.structure(credential.kind).label
    )


class _Row(QTreeWidgetItem):
    """A credential row that sorts ignoring case and accents."""

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        tree = self.treeWidget()
        column = tree.sortColumn() if tree is not None else 0
        return sort_key(self.text(column)) < sort_key(other.text(column))


class MainWindow(QMainWindow):
    """Browse and edit an unlocked vault."""

    closed = Signal()
    vault_moved = Signal(object)
    preferences_changed = Signal()

    def __init__(
        self,
        session: Session,
        clipboard: SecretClipboard,
        parent: QWidget | None = None,
        *,
        secrets: CredentialStore | None = None,
        preferences: Preferences | None = None,
    ) -> None:
        super().__init__(parent)
        self._secrets = secrets
        self._preferences = preferences
        self._session = session
        self._clipboard = clipboard
        self._categories: dict[uuid.UUID, Category] = {}
        self._credentials: dict[uuid.UUID, Credential] = {}
        self._terminals: list[SshTerminalWindow] = []
        self.setWindowTitle(APP_NAME)
        self.resize(960, 600)

        self.category_tree = QTreeWidget()
        self.category_tree.setObjectName("categoryTree")
        self.category_tree.setHeaderLabels([self.tr("Categories")])
        self.category_tree.setExpandsOnDoubleClick(False)
        # Always expanded, so no room is kept for an expand arrow.
        self.category_tree.setRootIsDecorated(False)
        self.category_tree.setTabKeyNavigation(False)
        self.credential_list = QTreeWidget()
        self.credential_list.setItemDelegate(
            _ExpiryDelegate(self.credential_list)
        )
        self.credential_list.setHeaderLabels(
            [
                self.tr("Name"),
                self.tr("Credential structure"),
                self.tr("User name"),
                self.tr("URL"),
                self.tr("Category"),
            ]
        )
        self.credential_list.setColumnHidden(_CATEGORY_COLUMN, True)
        self.credential_list.setRootIsDecorated(False)
        self.credential_list.setSortingEnabled(True)
        self.credential_list.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.search = QLineEdit()
        self.search.setPlaceholderText(self.tr("Search credentials"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda *_: self.reload_credentials())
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
        for tree in (self.category_tree, self.credential_list):
            tree.itemSelectionChanged.connect(
                lambda t=tree: self._bold_selection(t)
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
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.addWidget(self.search)
        right_layout.addWidget(self.credential_list)
        splitter.addWidget(right)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([260, 700])
        self.setCentralWidget(splitter)
        # Tab moves between the two lists, and back again.
        # Tab alternates between the two lists; the search is reached by
        # its shortcut or by a click.
        self.search.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setTabOrder(self.category_tree, self.credential_list)
        self.category_tree.setFocus()
        QApplication.instance().focusChanged.connect(self._focus_changed)
        self.category_tree.installEventFilter(self)
        self.credential_list.installEventFilter(self)

        toolbar = QToolBar()
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(18, 18))
        self.addToolBar(toolbar)
        self.toolbar = toolbar
        self.new_category_action = self._action(
            self.tr("New category"),
            self.new_category,
            "",
            "folder-plus",
        )
        self.new_credential_action = self._action(
            self.tr("New credential"),
            self.new_credential,
            "",
            "user-round-plus",
        )
        self.lock_action = self._action(
            self.tr("Lock"), session.lock, "", "lock"
        )
        toolbar.addAction(self.new_category_action)
        toolbar.addAction(self.new_credential_action)
        spacer = QWidget()
        spacer.setObjectName("spacer")
        spacer.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        toolbar.addWidget(spacer)
        self.trash_button_action = self._action(
            self.tr("Trash"), self.show_trash, "", "trash"
        )
        toolbar.addAction(self.trash_button_action)
        toolbar.addAction(self.lock_action)
        # Only the lists and the search take the Tab key.
        for button in toolbar.findChildren(QWidget):
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._tray: QSystemTrayIcon | None = None
        self.copy_username_action = self._action(
            self.tr("Copy user name"), self.copy_username
        )
        self.copy_password_action = self._action(
            self.tr("Copy password"), self.copy_password
        )
        self.open_url_action = self._action(self.tr("Open URL"), self.open_url)
        self.autotype_action = self._action(
            self.tr("Auto-Type"), self.autotype
        )
        self.ssh_connect_action = self._action(
            self.tr("Connect with SSH"), self.connect_ssh
        )
        self.search_action = self._action(
            self.tr("Search credentials"), self.search.setFocus
        )
        self.minimize_action = self._action(
            self.tr("Minimize to the system tray"),
            self.minimize_to_tray,
        )
        # These work anywhere in the window, not only from a menu.
        for action in (
            self.new_category_action,
            self.new_credential_action,
            self.lock_action,
            self.copy_username_action,
            self.copy_password_action,
            self.open_url_action,
            self.autotype_action,
            self.ssh_connect_action,
            self.minimize_action,
            self.search_action,
        ):
            self.addAction(action)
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
        file_menu.addSeparator()
        self.trash_action = file_menu.addAction(
            self.tr("Trash…"), self.show_trash
        )
        file_menu.addSeparator()
        self.preferences_action = file_menu.addAction(
            self.tr("Preferences…"), self.show_preferences
        )
        tools_menu = self.menuBar().addMenu(self.tr("Tools"))
        self.audit_action = tools_menu.addAction(
            self.tr("Security audit…"), self.show_audit
        )
        tools_menu.addSeparator()
        self.breach_action = tools_menu.addAction(
            self.tr("Leak check…"), self.run_breach_check
        )
        self.breach_reports_action = tools_menu.addAction(
            self.tr("Saved leak reports…"), self.show_breach_reports
        )
        tools_menu.addSeparator()
        self.ssh_agent_action = tools_menu.addAction(
            self.tr("SSH agent"), self.toggle_ssh_agent
        )
        self.ssh_agent_action.setCheckable(True)
        self.browser_action = tools_menu.addAction(
            self.tr("Browser integration…"), self.show_browser
        )
        help_menu = self.menuBar().addMenu(self.tr("Help"))
        self.manual_action = help_menu.addAction(
            self.tr("User manual"), self.show_manual
        )
        self.shortcuts_action = help_menu.addAction(
            self.tr("Keyboard shortcuts"), self.show_shortcuts
        )
        help_menu.addSeparator()
        self.about_action = help_menu.addAction(
            self.tr("About"), self.show_about
        )
        self.updates_action = help_menu.addAction(
            self.tr("Check for updates"), self.check_updates
        )
        self.file_menu = file_menu
        self.tools_menu = tools_menu
        self.help_menu = help_menu
        self._menu_shortcuts = {
            name: QShortcut(
                QKeySequence(),
                self,
                lambda m=menu: self._open_menu(m),
            )
            for name, menu in (
                ("file_menu", file_menu),
                ("tools_menu", tools_menu),
                ("help_menu", help_menu),
            )
        }
        shortcuts.changed.connect(self.apply_shortcuts)
        self.apply_shortcuts()
        self._menu_icons = {
            self.manual_action: "book-open",
            self.shortcuts_action: "keyboard",
            self.about_action: "info",
            self.updates_action: "refresh-cw",
            self.move_action: "hard-drive" if remote else "cloud",
            self.preferences_action: "settings",
            self.trash_action: "trash",
            self.audit_action: "shield-check",
            self.breach_action: "shield",
            self.breach_reports_action: "folder-open",
            self.import_action: "file-down",
            self.export_action: "file-up",
            self.backup_action: "hard-drive-download",
        }
        self._set_menu_icons()
        self._ssh_label = QLabel(self.tr("SSH agent running"))
        self.statusBar().addPermanentWidget(self._ssh_label)
        self._browser_label = QLabel(self.tr("Browser integration on"))
        self.statusBar().addPermanentWidget(self._browser_label)
        self._ssh_label.setVisible(False)
        self._browser_label.setVisible(False)
        self.statusBar().setVisible(False)
        self._ssh_agent = SshAgentController(
            session_credentials(self._session),
            lambda: (
                self._preferences.ssh_minutes() if self._preferences else 5
            ),
            self,
        )
        self._ssh_agent.state_changed.connect(self._ssh_state_changed)
        self._browser = BrowserBridgeController(
            lambda: self._session.service,
            lambda: (
                self._preferences.browser_confirm_fill()
                if self._preferences
                else True
            ),
            self._session.activity,
            self,
        )
        self._browser.state_changed.connect(self._browser_state_changed)
        theme.changed.connect(self._theme_changed)
        self._expiry_timer = QTimer(self)
        self._expiry_timer.setInterval(30_000)
        self._expiry_timer.timeout.connect(self.refresh_expiry)
        self._expiry_timer.start()
        self.reload()
        if preferences is not None and preferences.ssh_agent():
            QTimer.singleShot(0, self._sync_ssh_agent)
        if preferences is not None and preferences.browser():
            QTimer.singleShot(0, self._sync_browser)

    def apply_shortcuts(self) -> None:
        """Give every action the key sequence the user chose."""
        for name, action in (
            ("new_category", self.new_category_action),
            ("new_credential", self.new_credential_action),
            ("lock", self.lock_action),
            ("copy_username", self.copy_username_action),
            ("copy_password", self.copy_password_action),
            ("open_url", self.open_url_action),
            ("autotype", self.autotype_action),
            ("ssh_connect", self.ssh_connect_action),
            ("minimize", self.minimize_action),
            ("search", self.search_action),
            ("manual", self.manual_action),
        ):
            action.setShortcut(QKeySequence(shortcuts.key(name)))
        for name, shortcut in self._menu_shortcuts.items():
            shortcut.setKey(QKeySequence(shortcuts.key(name)))

    @staticmethod
    def _bold_selection(tree: QTreeWidget) -> None:
        """Show the selected items in bold and the others in regular."""
        stack = [tree.topLevelItem(i) for i in range(tree.topLevelItemCount())]
        while stack:
            item = stack.pop()
            stack.extend(item.child(i) for i in range(item.childCount()))
            bold = item.isSelected()
            for column in range(tree.columnCount()):
                font = item.font(column)
                if font.bold() != bold:
                    font.setBold(bold)
                    item.setFont(column, font)

    def showEvent(self, event: QShowEvent) -> None:
        """Make sure something is selected when the window appears."""
        super().showEvent(event)
        tree = self.category_tree
        if not tree.selectedItems() and tree.topLevelItemCount() > 0:
            first = tree.topLevelItem(0)
            tree.setCurrentItem(first)
            first.setSelected(True)
        self._bold_selection(tree)

    def _focus_changed(self, _old: object, new: object) -> None:
        """Keep a single selected item on the screen: in the focused list."""
        if new is self.credential_list:
            if (
                self.credential_list.currentItem() is None
                and self.credential_list.topLevelItemCount() > 0
            ):
                first = self.credential_list.topLevelItem(0)
                self.credential_list.setCurrentItem(first)
            item = self.credential_list.currentItem()
            if item is not None:
                item.setSelected(True)
            self.category_tree.clearSelection()
        elif new is self.category_tree:
            item = self.category_tree.currentItem()
            if item is not None:
                item.setSelected(True)
            self.credential_list.clearSelection()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Open the selected item for editing when Enter is pressed."""
        if (
            event.type() == QEvent.Type.KeyPress
            and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
            and event.modifiers() == Qt.KeyboardModifier.NoModifier
        ):
            if watched is self.category_tree:
                if self.category_tree.currentItem() is not None:
                    self.edit_category()
                    return True
            elif watched is self.credential_list:
                if self.credential_list.currentItem() is not None:
                    self.edit_credential()
                    return True
        return super().eventFilter(watched, event)

    def show_trash(self) -> None:
        """Open the trash."""
        service = self._session.service
        if service is None:
            return
        dialog = TrashDialog(service, self, on_change=self.reload)
        dialog.exec()
        dialog.deleteLater()

    def show_audit(self) -> None:
        """Audit the passwords and show the report.

        The report is kept only while its window is open.
        """
        service = self._session.service
        if service is None:
            return
        try:
            with busy(self, self.tr("Checking the passwords…")) as notice:
                credentials = notice.run(service.all_credentials)
                report = notice.run(lambda: audit.audit(credentials))
        except VaultError as error:
            self._report(error)
            return
        dialog = AuditDialog(report, self)
        dialog.exec()
        chosen = dialog.chosen
        dialog.deleteLater()
        if chosen is not None:
            for credential in credentials:
                if credential.id == chosen:
                    self._edit_credential_dialog(credential)
                    break

    def run_breach_check(self) -> None:
        """Compare the passwords with the known leaks and save the report.

        The user approves every run: a 5-character fragment of the hash of
        each password is sent to the leak service. The passwords and the
        whole hashes never leave the computer.
        """
        service = self._session.service
        if service is None:
            return
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr(
                "The passwords will be compared with the Have I Been Pwned "
                "list of leaked passwords (api.pwnedpasswords.com).\n\n"
                "Only the first 5 characters of a one-way hash of each "
                "password are sent. The passwords themselves, and the rest "
                "of the hashes, never leave this computer.\n\n"
                "The report is saved in the vault, with names and counts "
                "only. Continue?"
            ),
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            with busy(self, self.tr("Reading the passwords…")) as notice:
                credentials = notice.run(service.all_credentials)
        except VaultError as error:
            self._report(error)
            return
        progress = QProgressDialog(
            self.tr("Checking the passwords…"),
            self.tr("Cancel"),
            0,
            len([item for item in credentials if audit.audits(item)]),
            self,
        )
        progress.setWindowTitle(APP_NAME)
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setMinimumDuration(0)
        progress.setAutoClose(False)
        progress.setAutoReset(False)

        def step(done: int, total: int) -> None:
            progress.setMaximum(total)
            progress.setValue(done)
            QApplication.processEvents()

        try:
            report = breach.check(
                credentials,
                breach.http_fetch(),
                step,
                progress.wasCanceled,
            )
        except breach.BreachCancelled:
            return
        except breach.BreachError:
            self.warn(
                self.tr(
                    "The leak service could not be reached. Check the "
                    "connection and try again."
                )
            )
            return
        finally:
            progress.close()
            progress.deleteLater()
        try:
            saved = service.save_report(breach.REPORT_KIND, report.to_data())
        except VaultError as error:
            self._report(error)
            return
        self._show_breach_report(report, saved.created_at, credentials)

    def _show_breach_report(
        self,
        report: breach.BreachReport,
        created_at: str,
        credentials: list[Credential] | None = None,
    ) -> None:
        """Show a leak report and edit the credential picked in it."""
        dialog = BreachReportDialog(report, created_at, self)
        dialog.exec()
        chosen = dialog.chosen
        dialog.deleteLater()
        self._edit_chosen(chosen, credentials)

    def _edit_chosen(
        self,
        chosen: uuid.UUID | None,
        credentials: list[Credential] | None = None,
    ) -> None:
        """Edit the credential chosen in a report, if it still exists."""
        service = self._session.service
        if chosen is None or service is None:
            return
        try:
            pool = credentials or service.all_credentials()
        except VaultError as error:
            self._report(error)
            return
        for credential in pool:
            if credential.id == chosen:
                self._edit_credential_dialog(credential)
                return

    def show_breach_reports(self) -> None:
        """List the saved leak reports."""
        service = self._session.service
        if service is None:
            return
        try:
            dialog = BreachHistoryDialog(service, self)
        except VaultError as error:
            self._report(error)
            return
        dialog.exec()
        chosen = dialog.chosen
        dialog.deleteLater()
        self._edit_chosen(chosen)

    def toggle_ssh_agent(self) -> None:
        """Start or stop the SSH agent from the Tools menu."""
        enabled = self.ssh_agent_action.isChecked()
        if self._preferences is not None:
            self._preferences.set_ssh_agent(enabled)
        self._sync_ssh_agent()

    def _sync_ssh_agent(self) -> None:
        """Make the agent match the preference."""
        wanted = (
            self._preferences is not None and self._preferences.ssh_agent()
        )
        if not wanted or self._session.service is None:
            self._ssh_agent.stop()
            self.ssh_agent_action.setChecked(False)
            return
        if self._ssh_agent.running:
            self._ssh_agent.refresh()
            return
        try:
            result = self._ssh_agent.start()
        except (agent_channel.ChannelError, VaultError):
            if self._preferences is not None:
                self._preferences.set_ssh_agent(False)
            self.ssh_agent_action.setChecked(False)
            self.warn(
                self.tr(
                    "The SSH agent could not be started: the address is "
                    "already in use or not allowed."
                )
            )
            return
        self.ssh_agent_action.setChecked(True)
        if result.skipped:
            self.warn(
                self.tr(
                    "These SSH keys could not be read and are not served "
                    "(the key is damaged or needs another passphrase):\n{0}"
                ).format("\n".join(result.skipped))
            )

    def _ssh_state_changed(self, running: bool) -> None:
        self._ssh_label.setVisible(running)
        self._update_status_bar()
        self.ssh_agent_action.setChecked(running)

    def _browser_state_changed(self, running: bool) -> None:
        self._browser_label.setVisible(running)
        self._update_status_bar()

    def _update_status_bar(self) -> None:
        self.statusBar().setVisible(
            self._ssh_agent.running or self._browser.running
        )

    def _sync_browser(self) -> None:
        """Make the browser integration match the preference."""
        wanted = self._preferences is not None and self._preferences.browser()
        if not wanted or self._session.service is None:
            self._browser.stop()
            return
        if self._browser.running:
            return
        try:
            self._browser.start()
        except (agent_channel.ChannelError, VaultError):
            if self._preferences is not None:
                self._preferences.set_browser(False)
            self.warn(
                self.tr(
                    "The browser integration could not be started: the "
                    "address is already in use, or the credential store of "
                    "the system is not available."
                )
            )

    def show_browser(self) -> None:
        """Open the browser integration window."""
        if self._preferences is None:
            return
        dialog = BrowserDialog(
            self._preferences,
            self._browser,
            default_vault_path().parent / "browser",
            self._sync_browser,
            self,
        )
        dialog.exec()
        dialog.deleteLater()

    def show_preferences(self) -> None:
        """Open the preferences and apply what the user changes."""
        if self._preferences is None:
            return
        dialog = PreferencesDialog(self._preferences, self)
        dialog.password_requested.connect(self.change_password)
        dialog.browser_requested.connect(self.show_browser)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._preferences.store(*dialog.choices())
            self._preferences.set_protect(dialog.protect.isChecked())
            self._preferences.set_ssh_agent(dialog.ssh_agent.isChecked())
            self._preferences.set_ssh_minutes(
                int(dialog.ssh_minutes.currentData())
            )
            self._sync_ssh_agent()
            self.preferences_changed.emit()
        dialog.deleteLater()

    def _open_menu(self, menu: QMenu) -> None:
        """Open a menu of the menu bar from the keyboard."""
        bar = self.menuBar()
        rect = bar.actionGeometry(menu.menuAction())
        menu.popup(bar.mapToGlobal(rect.bottomLeft()))

    def show_manual(self) -> None:
        """Show the user manual."""
        ManualDialog(self).exec()

    def show_shortcuts(self) -> None:
        """Show the list of keyboard shortcuts."""
        ShortcutsDialog(self).exec()

    def show_about(self) -> None:
        """Show the About window."""
        AboutDialog(self).exec()

    def check_updates(self) -> None:
        """Ask the web site for the latest version and tell the result.

        The user asked for it by choosing the menu item. Nothing about the
        user or the vault is sent. A different version number sends the user
        to the web site, in the default browser.
        """
        try:
            with busy(self, self.tr("Checking for updates…")) as notice:
                latest = notice.run(updates.http_latest_version())
        except updates.UpdateError:
            self.warn(
                self.tr(
                    "The update service could not be reached. Check the "
                    "connection and try again."
                )
            )
            return
        notice_box = UpdateNotice(not updates.is_current(latest), self)
        notice_box.exec()
        if notice_box.wants_download:
            QDesktopServices.openUrl(QUrl(WEBSITE_URL))
        notice_box.deleteLater()

    # System tray

    def minimize_to_tray(self) -> None:
        """Hide the window and keep an icon in the system tray.

        Without a system tray (some Linux desktops) it is a plain minimize.
        """
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.showMinimized()
            return
        if self._tray is None:
            tray = QSystemTrayIcon(app_icon(), self)
            tray.setToolTip(APP_NAME)
            menu = QMenu()
            menu.addAction(self.tr("Restore"), self.restore_from_tray)
            menu.addAction(self.tr("Lock"), self._session.lock)
            menu.addSeparator()
            menu.addAction(self.tr("Quit"), self.close)
            tray.setContextMenu(menu)
            tray.activated.connect(self._tray_activated)
            self._tray = tray
            self._tray_menu = menu
        self._tray.show()
        self.hide()

    def restore_from_tray(self) -> None:
        """Show the window again and remove the tray icon."""
        if self._tray is not None:
            self._tray.hide()
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _tray_activated(
        self, reason: QSystemTrayIcon.ActivationReason
    ) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.restore_from_tray()

    def changeEvent(self, event: QEvent) -> None:
        """Send the window to the tray when the user minimizes it."""
        super().changeEvent(event)
        if (
            event.type() == QEvent.Type.WindowStateChange
            and self.isMinimized()
            and QSystemTrayIcon.isSystemTrayAvailable()
        ):
            QTimer.singleShot(0, self.minimize_to_tray)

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
            categories,
            key=lambda item: (item.parent_id is not None, sort_key(item.name)),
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
            chosen = nodes.get(select, fallback)
            self.category_tree.setCurrentItem(chosen)
            chosen.setSelected(True)
            self._bold_selection(self.category_tree)
        self.category_tree.blockSignals(False)
        self.reload_credentials()
        if self._ssh_agent.running:
            self._ssh_agent.refresh()

    def reload_credentials(self) -> None:
        """Show the credentials of the selected category, or the matches."""
        service = self._session.service
        category = self.current_category()
        current = self.current_credential()
        query = sort_key(self.search.text().strip())[0]
        self.credential_list.setSortingEnabled(False)
        self.credential_list.clear()
        self._credentials = {}
        self.new_credential_action.setEnabled(category is not None)
        self.credential_list.setColumnHidden(_CATEGORY_COLUMN, not query)
        if service is None or category is None:
            self.credential_list.setSortingEnabled(True)
            return
        try:
            if query:
                # One read for the whole vault, not one per category.
                shown = [
                    (credential, self._category_path(owner))
                    for credential in service.all_credentials()
                    if (owner := self._categories.get(credential.category_id))
                    and self._matches(credential, query)
                ]
            else:
                shown = [
                    (credential, "")
                    for credential in service.credentials(category.id)
                ]
        except VaultError as error:
            self._report(error)
            self.credential_list.setSortingEnabled(True)
            return
        for credential, path in shown:
            self._credentials[credential.id] = credential
            row = _Row(
                [
                    credential.name,
                    _structure_label(credential),
                    credential.username,
                    credential.url,
                    path,
                ]
            )
            row.setIcon(0, icon(credential.icon))
            row.setData(0, _ROLE, str(credential.id))
            self.credential_list.addTopLevelItem(row)
            self._paint_expiry(row, credential)
            if current is not None and current.id == credential.id:
                self.credential_list.setCurrentItem(row)
        self.credential_list.setSortingEnabled(True)
        if not self.credential_list.hasFocus():
            self.credential_list.clearSelection()
        self._bold_selection(self.credential_list)

    def _paint_expiry(
        self, row: QTreeWidgetItem, credential: Credential
    ) -> None:
        """Show the text of an expired credential in red."""
        brush = (
            QBrush(QColor(colors()["danger"]))
            if credential.is_expired()
            else QBrush()
        )
        for column in range(self.credential_list.columnCount()):
            row.setForeground(column, brush)

    def refresh_expiry(self) -> None:
        """Repaint the rows, as credentials expire while the app is open."""
        for index in range(self.credential_list.topLevelItemCount()):
            row = self.credential_list.topLevelItem(index)
            credential = self._credentials.get(uuid.UUID(row.data(0, _ROLE)))
            if credential is not None:
                self._paint_expiry(row, credential)

    @staticmethod
    def _matches(credential: Credential, query: str) -> bool:
        """Tell whether a credential matches the search (not the password)."""
        text = " ".join(
            (
                credential.name,
                _structure_label(credential),
                credential.description,
                credential.url,
                credential.username,
            )
        )
        return query in sort_key(text)[0]

    def _category_path(self, category: Category) -> str:
        parent = self._categories.get(category.parent_id)
        if parent is None:
            return category.name
        return f"{parent.name} / {category.name}"

    def wipe(self) -> None:
        """Remove every decrypted value from the window."""
        self._ssh_agent.stop()
        self._browser.stop()
        self.close_terminals()
        if self._tray is not None:
            self._tray.hide()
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
        credential = self.current_credential()
        keys = (
            structures.field_keys(credential.kind)
            if credential is not None
            else ()
        )
        copy_user = menu.addAction(
            self.tr("Copy user name"), self.copy_username
        )
        copy_user.setEnabled("username" in keys)
        copy_pass = menu.addAction(
            self.tr("Copy password"), self.copy_password
        )
        copy_pass.setEnabled("password" in keys)
        open_url = menu.addAction(self.tr("Open URL"), self.open_url)
        open_url.setEnabled(
            credential is not None and web_url(credential.url) is not None
        )
        autotype_action = menu.addAction(self.tr("Auto-Type"), self.autotype)
        available, reason = autotype.availability()
        autotype_action.setEnabled(
            credential is not None
            and available
            and structures.has_login(credential.kind)
        )
        if not available:
            autotype_action.setToolTip(self._autotype_reason(reason))
        ssh_action = menu.addAction(
            self.tr("Connect with SSH"), self.connect_ssh
        )
        ssh_action.setEnabled(
            credential is not None
            and credential.kind == ssh_agent.SSH_KIND
            and bool(credential.fields.get("host", "").strip())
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
        """Move the selected category to the trash if it is empty."""
        category = self.current_category()
        if category is not None and self.confirm(category.name):
            self._apply(lambda s: s.trash_category(category) and None)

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
        """Move the selected credential to the trash."""
        credential = self.current_credential()
        if credential is not None and self.confirm(credential.name):
            self._apply(lambda s: s.trash_credential(credential) and None)

    def copy_username(self) -> None:
        """Copy the user name of the selected credential."""
        credential = self.current_credential()
        if (
            credential is not None
            and "username" in structures.field_keys(credential.kind)
            and not self._session.check()
        ):
            self._clipboard.copy(credential.username)
            show_toast(self, self.tr("Copied"))

    def copy_password(self) -> None:
        """Copy the password of the selected credential."""
        credential = self.current_credential()
        if (
            credential is not None
            and "password" in structures.field_keys(credential.kind)
            and not self._session.check()
        ):
            self._clipboard.copy(credential.password)
            show_toast(self, self.tr("Copied"))

    def _autotype_reason(self, reason: str) -> str:
        """Say why Auto-Type is not available here."""
        if reason == "wayland":
            return self.tr(
                "Auto-Type does not work on Wayland, which does not let a "
                "program type into another one. Log in to an X11 session "
                "to use it."
            )
        if reason == "no-xdotool":
            return self.tr(
                "Auto-Type needs the xdotool program. Install it with the "
                "package manager of your system."
            )
        return self.tr("Auto-Type is not available on this system.")

    def _known_hosts(self) -> ssh_session.KnownHosts:
        """Return the file of the host keys the user accepted."""
        folder = QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.AppDataLocation
        )
        return ssh_session.KnownHosts(Path(folder) / "known_hosts.json")

    def connect_ssh(self) -> None:
        """Open a terminal window connected to the server of the credential."""
        credential = self.current_credential()
        if credential is None:
            return
        if credential.kind != ssh_agent.SSH_KIND:
            QMessageBox.information(
                self,
                APP_NAME,
                self.tr(
                    "Connecting with SSH needs a credential of the SSH keys "
                    "structure."
                ),
            )
            return
        try:
            target = ssh_session.target_for(credential)
        except ssh_session.SshError:
            QMessageBox.warning(
                self,
                APP_NAME,
                self.tr(
                    "Fill in the server and the user name of the credential "
                    "to connect."
                ),
            )
            return
        window = SshTerminalWindow(
            target, credential, self._known_hosts(), self
        )
        self._terminals.append(window)
        window.destroyed.connect(
            lambda *_: (
                self._terminals.remove(window)
                if window in self._terminals
                else None
            )
        )
        window.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        window.show()
        window.start()

    def close_terminals(self) -> None:
        """Close every terminal window, ending its connection."""
        for window in list(self._terminals):
            window.shutdown()
            window.close()
        self._terminals.clear()

    def autotype(self) -> None:
        """Type the user name and the password into another window.

        The window is minimized, and after a few seconds the user name, a
        Tab and the password are typed where the focus is. Enter is not
        pressed.
        """
        credential = self.current_credential()
        if credential is None:
            return
        if not structures.has_login(credential.kind):
            QMessageBox.information(
                self,
                APP_NAME,
                self.tr(
                    "Auto-Type needs a credential structure with a user "
                    "name and a password."
                ),
            )
            return
        available, reason = autotype.availability()
        if not available:
            QMessageBox.warning(self, APP_NAME, self._autotype_reason(reason))
            return
        seconds = AUTOTYPE_DELAY_MS // 1000
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr(
                "This window will minimize and, after {0} seconds, the "
                "user name, a Tab and the password will be typed in the "
                "window that has the focus then. Switch to the right "
                "window and field. Continue?"
            ).format(seconds),
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        username, password = credential.username, credential.password
        self.minimize_to_tray()
        QTimer.singleShot(
            AUTOTYPE_DELAY_MS,
            lambda: self._type_credential(username, password),
        )

    def _type_credential(self, username: str, password: str) -> None:
        # The vault may have been locked while the user switched windows.
        if self._session.service is None:
            return
        try:
            autotype.type_credential(username, password)
        except autotype.AutoTypeError:
            self.restore_from_tray()
            QMessageBox.warning(
                self,
                APP_NAME,
                self.tr("The user name and the password could not be typed."),
            )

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
        service = self._session.service
        stored = []
        if service is not None and credential.version:
            try:
                stored = service.attachments(credential.id)
            except VaultError as error:
                self._report(error)
        holder: list[CredentialDialog] = []

        def save(notice: BusyNotice) -> None:
            dialog = holder[0]
            added, removed = dialog.attachment_changes()
            result = dialog.result_credential()
            # The storage work runs in another thread so that the icon of
            # the notice keeps turning; the screen is updated afterwards.
            self._apply(
                lambda s: notice.run(
                    lambda: self._save_with_attachments(
                        s, result, added, removed
                    )
                )
            )

        dialog = CredentialDialog(
            credential,
            self._category_labels(),
            self,
            clipboard=self._clipboard,
            attachments=stored,
            on_save=save,
        )
        holder.append(dialog)
        if dialog.exec() == QDialog.DialogCode.Accepted and not dialog.saved:
            # The dialog was closed without its own save (a caller that
            # replaces it); save here, with the same notice.
            with busy(self, self.tr("Saving…")) as notice:
                save(notice)
        dialog.deleteLater()

    @staticmethod
    def _save_with_attachments(
        service: VaultService,
        credential: Credential,
        added: list[tuple[str, bytes]],
        removed: list[Attachment],
    ) -> uuid.UUID:
        """Save a credential, then its attachment changes."""
        saved = service.save_credential(credential)
        for attachment in removed:
            service.delete_attachment(attachment)
        for name, data in added:
            service.add_attachment(saved.id, name, data)
        return saved.category_id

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
        """Ask before moving something to the trash."""
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr('Move "{0}" to the trash?').format(name),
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
        self._ssh_agent.stop()
        self._browser.stop()
        self.close_terminals()
        if self._tray is not None:
            self._tray.hide()
        super().closeEvent(event)
        self.closed.emit()
