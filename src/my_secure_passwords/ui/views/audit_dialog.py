"""The security audit: a score for the vault and the passwords to fix."""

import uuid

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QLabel,
    QProgressBar,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.core import audit
from my_secure_passwords.ui.components.strength_bar import score_color

_ROLE = Qt.ItemDataRole.UserRole


class AuditDialog(QDialog):
    """Show the report of an audit; double-click a credential to edit it."""

    def __init__(
        self, report: audit.AuditReport, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.report = report
        self.chosen: uuid.UUID | None = None
        self.setWindowTitle(self.tr("Security audit"))
        self.setMinimumSize(620, 480)
        self.score_label = QLabel()
        self.score_label.setObjectName("auditScore")
        font = self.score_label.font()
        font.setPointSize(font.pointSize() + 8)
        font.setBold(True)
        self.score_label.setFont(font)
        self.grade_label = QLabel()
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(10)
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(
            [self.tr("Credential"), self.tr("User name"), self.tr("Detail")]
        )
        self.tree.setRootIsDecorated(True)
        self.tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.tree.itemDoubleClicked.connect(self._open)
        hint = QLabel(
            self.tr(
                "Nothing here is saved. Double-click a credential to edit it."
            )
        )
        hint.setWordWrap(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        close.setText(self.tr("Close"))
        close.setProperty("tall", True)
        layout = QVBoxLayout(self)
        layout.addWidget(self.score_label)
        layout.addWidget(self.grade_label)
        layout.addWidget(self.bar)
        layout.addWidget(self.summary)
        layout.addWidget(self.tree, 1)
        layout.addWidget(hint)
        layout.addWidget(buttons)
        self._fill()

    def _grade_text(self, grade: str) -> str:
        return {
            audit.EXCELLENT: self.tr("Excellent"),
            audit.GOOD: self.tr("Good"),
            audit.FAIR: self.tr("Fair"),
            audit.POOR: self.tr("Poor"),
        }.get(grade, self.tr("No passwords to check"))

    def _fill(self) -> None:
        """Show the score and the findings."""
        report = self.report
        self.score_label.setText(f"{report.score} / 100")
        self.grade_label.setText(self._grade_text(report.grade))
        self.bar.setValue(report.score)
        color = score_color(report.score * 10 // 100).name()
        self.bar.setStyleSheet(
            "QProgressBar { border: none; border-radius: 5px; "
            "background: palette(mid); } "
            "QProgressBar::chunk { border-radius: 5px; "
            f"background: {color}; }}"
        )
        self.summary.setText(
            self.tr("{0} credentials with a password were checked.").format(
                report.total
            )
        )
        sections = (
            (
                self.tr("Weak passwords"),
                report.weak,
                lambda item: self.tr("Strength {0} of 10").format(item.score),
            ),
            (
                self.tr("Old passwords"),
                report.old,
                lambda item: self.tr("Not changed for {0} days").format(
                    item.days
                ),
            ),
            (
                self.tr("Expired"),
                report.expired,
                lambda item: self.tr("Expired {0} days ago").format(item.days),
            ),
            (
                self.tr("About to expire"),
                report.expiring,
                lambda item: self.tr("Expires in {0} days").format(item.days),
            ),
        )
        self.tree.clear()
        if report.reused:
            top = self._section(
                self.tr("Reused passwords"), report.reused_count
            )
            for group in report.reused:
                parent = QTreeWidgetItem(
                    [
                        self.tr("Same password in {0} credentials").format(
                            len(group)
                        )
                    ]
                )
                top.addChild(parent)
                for item in group:
                    parent.addChild(self._row(item, ""))
                parent.setExpanded(True)
            top.setExpanded(True)
        for title, items, detail in sections:
            if not items:
                continue
            top = self._section(title, len(items))
            for item in items:
                top.addChild(self._row(item, detail(item)))
            top.setExpanded(True)

    def _section(self, title: str, count: int) -> QTreeWidgetItem:
        top = QTreeWidgetItem([f"{title} ({count})"])
        font = top.font(0)
        font.setBold(True)
        top.setFont(0, font)
        self.tree.addTopLevelItem(top)
        return top

    @staticmethod
    def _row(item: audit.Item, detail: str) -> QTreeWidgetItem:
        row = QTreeWidgetItem([item.name, item.username, detail])
        row.setData(0, _ROLE, str(item.credential_id))
        return row

    def _open(self, row: QTreeWidgetItem) -> None:
        """Ask to edit the credential of a row and close the report."""
        value = row.data(0, _ROLE)
        if value:
            self.chosen = uuid.UUID(value)
            self.accept()
