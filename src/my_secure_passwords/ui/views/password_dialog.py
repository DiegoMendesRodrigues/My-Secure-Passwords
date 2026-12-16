"""Dialog to change the master password."""

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QWidget,
)

from my_secure_passwords.config import MIN_MASTER_PASSWORD_LENGTH
from my_secure_passwords.ui.components.strength_bar import StrengthBar


class ChangePasswordDialog(QDialog):
    """Ask for the current password and the new one twice."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Change master password"))
        self.setMinimumWidth(420)
        self.current = QLineEdit()
        self.new = QLineEdit()
        self.repeat = QLineEdit()
        for field in (self.current, self.new, self.repeat):
            field.setEchoMode(QLineEdit.EchoMode.Password)
            field.textChanged.connect(lambda *_: self._validate())
        self.strength = StrengthBar()
        self.new.textChanged.connect(self.strength.set_password)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        for button in buttons.buttons():
            button.setProperty("tall", True)
        self.save = buttons.button(QDialogButtonBox.StandardButton.Save)
        hint = QLabel(
            self.tr("Use at least {0} characters.").format(
                MIN_MASTER_PASSWORD_LENGTH
            )
        )

        layout = QFormLayout(self)
        layout.addRow(self.tr("Current password"), self.current)
        layout.addRow(self.tr("New password"), self.new)
        layout.addRow("", self.strength)
        layout.addRow(self.tr("Repeat new password"), self.repeat)
        layout.addRow(hint)
        layout.addRow(buttons)
        self._validate()

    def _validate(self) -> None:
        self.save.setEnabled(
            bool(self.current.text())
            and len(self.new.text()) >= MIN_MASTER_PASSWORD_LENGTH
            and self.new.text() == self.repeat.text()
        )
