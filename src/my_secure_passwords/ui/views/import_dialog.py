"""Dialog that maps the columns of a file to the fields of a credential."""

import uuid

from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.core.credential_table import (
    FIELDS,
    REQUIRED_FIELDS,
    detect_columns,
)

_NONE = -1


def field_label(name: str) -> str:
    """Return the translated name of a field of a credential."""
    return {
        "category": QCoreApplication.translate("ImportDialog", "Category"),
        "subcategory": QCoreApplication.translate(
            "ImportDialog", "Subcategory"
        ),
        "name": QCoreApplication.translate("ImportDialog", "Name"),
        "description": QCoreApplication.translate(
            "ImportDialog", "Description"
        ),
        "url": QCoreApplication.translate("ImportDialog", "URL"),
        "username": QCoreApplication.translate("ImportDialog", "User name"),
        "password": QCoreApplication.translate("ImportDialog", "Password"),
        "structure": QCoreApplication.translate(
            "ImportDialog", "Credential structure"
        ),
        "details": QCoreApplication.translate("ImportDialog", "Details"),
    }[name]


class ImportMappingDialog(QDialog):
    """Ask which column of the file goes to each field of the application.

    The columns are guessed from their titles. The name, the user name and
    the password are required; the rest may stay without a column.
    """

    def __init__(
        self,
        header: list[str],
        example: list[str],
        categories: list[tuple[uuid.UUID, str]],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Import credentials"))
        self.setMinimumWidth(560)
        self._example = example
        self._combos: dict[str, QComboBox] = {}
        self._previews: dict[str, QLabel] = {}
        guess = detect_columns(header)

        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        for column, title in enumerate(
            (
                self.tr("Field"),
                self.tr("Column of the file"),
                self.tr("Example"),
            )
        ):
            label = QLabel(f"<b>{title}</b>")
            grid.addWidget(label, 0, column)
        for row, name in enumerate(FIELDS, start=1):
            required = name in REQUIRED_FIELDS
            grid.addWidget(
                QLabel(field_label(name) + (" *" if required else "")), row, 0
            )
            combo = QComboBox()
            combo.addItem(self.tr("(none)"), _NONE)
            for index, title in enumerate(header):
                combo.addItem(title.strip() or self._numbered(index), index)
            combo.setCurrentIndex(combo.findData(guess.get(name, _NONE)))
            combo.currentIndexChanged.connect(
                lambda *_, field=name: self._changed(field)
            )
            preview = QLabel()
            preview.setTextInteractionFlags(
                Qt.TextInteractionFlag.NoTextInteraction
            )
            self._combos[name] = combo
            self._previews[name] = preview
            grid.addWidget(combo, row, 1)
            grid.addWidget(preview, row, 2)

        self.fallback = QComboBox()
        self.fallback.addItem(self.tr("Imported (new category)"), None)
        for category_id, label in categories:
            self.fallback.addItem(label, category_id)
        hint = QLabel(
            self.tr(
                "* Required. The URL and the other fields are optional. "
                "Rows without a category go to the category chosen below."
            )
        )
        hint.setWordWrap(True)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        self.import_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.import_button.setText(self.tr("Import"))
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            self.tr("Cancel")
        )
        for button in buttons.buttons():
            button.setProperty("tall", True)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(grid)
        layout.addWidget(hint)
        layout.addWidget(QLabel(self.tr("Category for rows without one")))
        layout.addWidget(self.fallback)
        layout.addWidget(buttons)
        for name in FIELDS:
            self._changed(name)

    def _numbered(self, index: int) -> str:
        return self.tr("Column {0}").format(index + 1)

    def _changed(self, name: str) -> None:
        """Show an example of the chosen column and check the mapping."""
        index = self._combos[name].currentData()
        text = ""
        if index != _NONE and index < len(self._example):
            text = self._example[index]
            if name == "password":
                text = "•" * min(len(text), 8)
        self._previews[name].setText(text)
        self.import_button.setEnabled(
            all(
                self._combos[item].currentData() != _NONE
                for item in REQUIRED_FIELDS
            )
        )

    def mapping(self) -> dict[str, int]:
        """Return the chosen column of each field that has one."""
        return {
            name: combo.currentData()
            for name, combo in self._combos.items()
            if combo.currentData() != _NONE
        }

    def fallback_id(self) -> uuid.UUID | None:
        """Return the existing category for rows without one, if chosen."""
        return self.fallback.currentData()
