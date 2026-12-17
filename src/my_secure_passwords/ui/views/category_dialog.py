"""Dialog to create or edit a category."""

import dataclasses
import uuid

from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QWidget,
)

from my_secure_passwords.models.entities import Category
from my_secure_passwords.ui.components.icon_picker import IconPicker
from my_secure_passwords.ui.shortcuts import shortcuts


class CategoryDialog(QDialog):
    """Edit the name, icon and position of a category."""

    def __init__(
        self,
        category: Category,
        roots: list[Category],
        has_children: bool,
        parent: QWidget | None = None,
    ) -> None:
        """Fill the form.

        Args:
            category: The category to edit; version 0 means a new one.
            roots: Categories that may contain this one.
            has_children: A category with subcategories stays at the root.
            parent: Parent widget.
        """
        super().__init__(parent)
        self._category = category
        self.setWindowTitle(
            self.tr("Edit category")
            if category.version
            else self.tr("New category")
        )
        self.setMinimumWidth(420)
        self.name = QLineEdit(category.name)
        self.parent_box = QComboBox()
        self.parent_box.addItem(self.tr("(top level)"), None)
        if not has_children:
            for root in roots:
                if root.id != category.id:
                    self.parent_box.addItem(root.name, str(root.id))
        if category.parent_id is not None:
            self.parent_box.setCurrentIndex(
                self.parent_box.findData(str(category.parent_id))
            )
        self.icons = IconPicker(category.icon)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        for button in buttons.buttons():
            button.setProperty("tall", True)
        save = buttons.button(QDialogButtonBox.StandardButton.Save)
        save.setShortcut(QKeySequence(shortcuts.key("save")))
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setShortcut(
            QKeySequence(shortcuts.key("cancel"))
        )
        self.name.textChanged.connect(
            lambda text: save.setEnabled(bool(text.strip()))
        )
        save.setEnabled(bool(category.name.strip()))

        layout = QFormLayout(self)
        layout.addRow(self.tr("Name"), self.name)
        layout.addRow(self.tr("Inside"), self.parent_box)
        layout.addRow(self.tr("Icon"), self.icons)
        layout.addRow(buttons)

    def result_category(self) -> Category:
        """Return the category with the values of the form."""
        data = self.parent_box.currentData()
        return dataclasses.replace(
            self._category,
            name=self.name.text().strip(),
            icon=self.icons.selected_icon(),
            parent_id=uuid.UUID(data) if data else None,
        )
