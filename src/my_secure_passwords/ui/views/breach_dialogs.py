"""The leak check: its report and the list of saved reports."""

import uuid

from PySide6.QtCore import QLocale, Qt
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
from my_secure_passwords.core import breach
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Report, parse_time

_ROLE = Qt.ItemDataRole.UserRole


def when(text: str) -> str:
    """Return a stored time as local date and time."""
    value = parse_time(text)
    if value is None:
        return text
    return QLocale().toString(
        value.astimezone().replace(tzinfo=None), QLocale.FormatType.ShortFormat
    )


class BreachReportDialog(QDialog):
    """Show a leak report; double-click a credential to edit it."""

    def __init__(
        self,
        report: breach.BreachReport,
        created_at: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.report = report
        self.chosen: uuid.UUID | None = None
        self.setWindowTitle(self.tr("Leak check report"))
        self.setMinimumSize(620, 420)
        self.when_label = QLabel(
            self.tr("Checked on {0}.").format(when(created_at))
        )
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(
            [
                self.tr("Credential"),
                self.tr("User name"),
                self.tr("Found in leaks"),
            ]
        )
        self.tree.setRootIsDecorated(False)
        self.tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.tree.itemDoubleClicked.connect(self._open)
        self.hint = QLabel(
            self.tr(
                "Change the passwords listed here, and never use them "
                "again. The report is saved in the vault; no password is "
                "in it."
            )
        )
        self.hint.setWordWrap(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setText(self.tr("Close"))
        close.setProperty("tall", True)
        layout = QVBoxLayout(self)
        layout.addWidget(self.when_label)
        layout.addWidget(self.summary)
        layout.addWidget(self.tree, 1)
        layout.addWidget(self.hint)
        layout.addWidget(buttons)
        self._fill()

    def _fill(self) -> None:
        report = self.report
        if report.found:
            self.summary.setText(
                self.tr(
                    "{0} of {1} passwords were found in known leaks."
                ).format(len(report.found), report.checked)
            )
        else:
            self.summary.setText(
                self.tr(
                    "None of the {0} passwords was found in known leaks."
                ).format(report.checked)
            )
        self.tree.clear()
        for item in report.found:
            row = QTreeWidgetItem(
                [
                    item.name,
                    item.username,
                    self.tr("{0} times").format(
                        QLocale().toString(item.count)
                    ),
                ]
            )
            row.setData(0, _ROLE, str(item.credential_id))
            self.tree.addTopLevelItem(row)

    def _open(self, row: QTreeWidgetItem) -> None:
        value = row.data(0, _ROLE)
        if value:
            self.chosen = uuid.UUID(value)
            self.accept()


class BreachHistoryDialog(QDialog):
    """List the saved leak reports; open or delete them."""

    def __init__(
        self, service: VaultService, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self._service = service
        self.chosen: uuid.UUID | None = None
        self.setWindowTitle(self.tr("Saved leak reports"))
        self.setMinimumSize(560, 380)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(
            [
                self.tr("Date"),
                self.tr("Passwords checked"),
                self.tr("Found in leaks"),
            ]
        )
        self.tree.setRootIsDecorated(False)
        self.tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        for column in (1, 2):
            self.tree.header().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.tree.itemDoubleClicked.connect(self.open_selected)
        self.tree.itemSelectionChanged.connect(self._update_buttons)
        self.empty_label = QLabel(self.tr("There are no saved reports yet."))
        self.open_button = QPushButton(self.tr("Open"))
        self.delete_button = QPushButton(self.tr("Delete"))
        for button in (self.open_button, self.delete_button):
            button.setProperty("tall", True)
        self.open_button.clicked.connect(self.open_selected)
        self.delete_button.clicked.connect(self.delete_selected)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setText(self.tr("Close"))
        close.setProperty("tall", True)
        buttons.addButton(
            self.delete_button, QDialogButtonBox.ButtonRole.ActionRole
        )
        buttons.addButton(
            self.open_button, QDialogButtonBox.ButtonRole.ActionRole
        )
        layout = QVBoxLayout(self)
        layout.addWidget(self.tree, 1)
        layout.addWidget(self.empty_label)
        layout.addWidget(buttons)
        self.reload()

    def reload(self) -> None:
        """Read the reports again, the newest first."""
        self.tree.clear()
        for report in self._service.reports(breach.REPORT_KIND):
            try:
                content = breach.BreachReport.from_data(report.data)
            except breach.BreachError:
                continue
            row = QTreeWidgetItem(
                [
                    when(report.created_at),
                    str(content.checked),
                    str(len(content.found)),
                ]
            )
            row.setData(0, _ROLE, report)
            self.tree.addTopLevelItem(row)
        self.empty_label.setVisible(self.tree.topLevelItemCount() == 0)
        if self.tree.topLevelItemCount():
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        self._update_buttons()

    def _selected(self) -> Report | None:
        row = self.tree.currentItem()
        return None if row is None else row.data(0, _ROLE)

    def _update_buttons(self) -> None:
        has = self._selected() is not None
        self.open_button.setEnabled(has)
        self.delete_button.setEnabled(has)

    def open_selected(self, *_args: object) -> None:
        """Show the selected report; a credential picked in it is chosen."""
        report = self._selected()
        if report is None:
            return
        content = breach.BreachReport.from_data(report.data)
        dialog = BreachReportDialog(content, report.created_at, self)
        dialog.exec()
        chosen = dialog.chosen
        dialog.deleteLater()
        if chosen is not None:
            self.chosen = chosen
            self.accept()

    def delete_selected(self) -> None:
        """Delete the selected report, after asking."""
        report = self._selected()
        if report is None:
            return
        answer = QMessageBox.question(
            self,
            APP_NAME,
            self.tr("Delete this report for good?"),
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._service.delete_report(report)
        self.reload()
