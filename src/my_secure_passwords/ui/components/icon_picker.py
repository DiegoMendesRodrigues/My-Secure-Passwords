"""Grid to choose one of the predefined icons."""

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import QListWidget, QListWidgetItem, QWidget

from my_secure_passwords.ui.icons import ICON_NAMES, icon


class IconPicker(QListWidget):
    """Show every icon and keep one selected."""

    def __init__(self, selected: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setViewMode(QListWidget.ViewMode.IconMode)
        self.setResizeMode(QListWidget.ResizeMode.Adjust)
        self.setMovement(QListWidget.Movement.Static)
        self.setIconSize(QSize(24, 24))
        self.setGridSize(QSize(36, 36))
        self.setMinimumHeight(120)
        for name in ICON_NAMES:
            item = QListWidgetItem(icon(name), "")
            item.setData(Qt.ItemDataRole.UserRole, name)
            item.setToolTip(name)
            self.addItem(item)
        self.select(selected)

    def select(self, name: str) -> None:
        """Select an icon; unknown names select the first one."""
        index = ICON_NAMES.index(name) if name in ICON_NAMES else 0
        self.setCurrentRow(index)

    def selected_icon(self) -> str:
        """Return the name of the selected icon."""
        return self.currentItem().data(Qt.ItemDataRole.UserRole)
