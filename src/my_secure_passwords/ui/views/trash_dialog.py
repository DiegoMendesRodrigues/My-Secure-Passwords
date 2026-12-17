"""The trash: deleted categories and credentials."""

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core.errors import VaultError
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import (
    Category,
    Credential,
    parse_time,
)
from my_secure_passwords.ui.icons import icon
from my_secure_passwords.ui.messages import describe

_ROLE = Qt.ItemDataRole.UserRole


class TrashDialog(QDialog):
    """List what was deleted; restore it or delete it for good."""

    def __init__(
        self,
        service: VaultService,
        parent: QWidget | None = None,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self._service = service
        self._on_change = on_change
        self._items: dict[str, Category | Credential] = {}
        self.setWindowTitle(self.tr("Trash"))
        self.setMinimumSize(560, 420)
        self.note = QLabel(
            self.tr(
                "Deleted categories and credentials stay here until you "
                "delete them for good."
            )
        )
        self.note.setWordWrap(True)
        self.tree = QTreeWidget()
        self.tree.setRootIsDecorated(False)
        self.tree.setHeaderLabels(
            [self.tr("Name"), self.tr("Type"), self.tr("Deleted on")]
        )
        self.tree.header().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        self.tree.itemSelectionChanged.connect(self._update_buttons)
        self.restore_button = QPushButton(self.tr("Restore"))
        self.delete_button = QPushButton(self.tr("Delete permanently"))
        self.empty_button = QPushButton(self.tr("Empty trash"))
        self.close_button = QPushButton(self.tr("Close"))
        for button in (
            self.restore_button,
            self.delete_button,
            self.empty_button,
            self.close_button,
        ):
            button.setProperty("tall", True)
            button.setAutoDefault(False)
        self.restore_button.clicked.connect(self.restore_selected)
        self.delete_button.clicked.connect(self.delete_selected)
        self.empty_button.clicked.connect(self.empty)
        self.close_button.clicked.connect(self.accept)
        buttons = QDialogButtonBox()
        buttons.addButton(
            self.restore_button, QDialogButtonBox.ButtonRole.ActionRole
        )
        buttons.addButton(
            self.delete_button, QDialogButtonBox.ButtonRole.ActionRole
        )
        buttons.addButton(
            self.empty_button, QDialogButtonBox.ButtonRole.ActionRole
        )
        buttons.addButton(
            self.close_button, QDialogButtonBox.ButtonRole.RejectRole
        )
        layout = QVBoxLayout(self)
        layout.addWidget(self.note)
        layout.addWidget(self.tree)
        layout.addWidget(buttons)
        self.reload()

    def reload(self) -> None:
        """Read the trash again."""
        self.tree.clear()
        self._items = {}
        try:
            categories, credentials = self._service.trash()
        except VaultError as error:
            QMessageBox.warning(self, APP_NAME, describe(error))
            return
        for kind, items in (
            (self.tr("Category"), categories),
            (self.tr("Credential"), credentials),
        ):
            for item in items:
                key = str(item.id)
                self._items[key] = item
                moment = parse_time(item.deleted_at)
                when = (
                    moment.astimezone().strftime("%Y-%m-%d %H:%M")
                    if moment is not None
                    else ""
                )
                row = QTreeWidgetItem([item.name, kind, when])
                row.setIcon(0, icon(item.icon))
                row.setData(0, _ROLE, key)
                self.tree.addTopLevelItem(row)
        self._update_buttons()

    def selected(self) -> list[Category | Credential]:
        """Return the selected items."""
        return [
            self._items[row.data(0, _ROLE)]
            for row in self.tree.selectedItems()
        ]

    def _update_buttons(self) -> None:
        chosen = bool(self.tree.selectedItems())
        self.restore_button.setEnabled(chosen)
        self.delete_button.setEnabled(chosen)
        self.empty_button.setEnabled(self.tree.topLevelItemCount() > 0)

    def restore_selected(self) -> None:
        """Take the selected items out of the trash."""
        self._run(
            lambda item: (
                self._service.restore_category(item)
                if isinstance(item, Category)
                else self._service.restore_credential(item)
            )
        )

    def delete_selected(self) -> None:
        """Delete the selected items for good, after asking."""
        items = self.selected()
        if not items or not self._confirm(
            self.tr(
                "Delete the selected items for good? This cannot be undone."
            )
        ):
            return
        # Credentials first: a category cannot go with something inside it.
        self._run(
            lambda item: (
                self._service.purge_category(item)
                if isinstance(item, Category)
                else self._service.delete_credential(item)
            ),
            items=sorted(items, key=lambda item: isinstance(item, Category)),
        )

    def empty(self) -> None:
        """Delete everything in the trash for good, after asking."""
        if not self._confirm(
            self.tr("Empty the trash? This cannot be undone.")
        ):
            return
        try:
            self._service.empty_trash()
        except VaultError as error:
            QMessageBox.warning(self, APP_NAME, describe(error))
        self._changed()

    def _confirm(self, text: str) -> bool:
        answer = QMessageBox.question(self, APP_NAME, text)
        return answer == QMessageBox.StandardButton.Yes

    def _run(
        self,
        operation: Callable[[Category | Credential], object],
        items: list[Category | Credential] | None = None,
    ) -> None:
        for item in items if items is not None else self.selected():
            try:
                operation(self._fresh(item))
            except VaultError as error:
                QMessageBox.warning(self, APP_NAME, describe(error))
                break
        self._changed()

    def _fresh(self, item: Category | Credential) -> Category | Credential:
        """Re-read an item, since an earlier step may have changed it."""
        categories, credentials = self._service.trash()
        for current in (*categories, *credentials):
            if current.id == item.id:
                return current
        return item

    def _changed(self) -> None:
        self.reload()
        if self._on_change is not None:
            self._on_change()
