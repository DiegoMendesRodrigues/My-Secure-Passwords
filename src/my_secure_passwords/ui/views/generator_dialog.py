"""Dialog that generates a password."""

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QWidget,
)

from my_secure_passwords.core.password_generator import (
    MAX_LENGTH,
    MIN_LENGTH,
    GeneratorOptions,
    generate_password,
)
from my_secure_passwords.ui.components.strength_bar import StrengthBar


class GeneratorDialog(QDialog):
    """Choose the characters and length, then accept a password."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Generate password"))
        self.setMinimumWidth(420)
        defaults = GeneratorOptions()
        self.length = QSpinBox()
        self.length.setRange(MIN_LENGTH, MAX_LENGTH)
        self.length.setValue(defaults.length)
        self.boxes = {
            "uppercase": QCheckBox(self.tr("Uppercase letters")),
            "lowercase": QCheckBox(self.tr("Lowercase letters")),
            "digits": QCheckBox(self.tr("Numbers")),
            "symbols": QCheckBox(self.tr("Special characters")),
            "latin": QCheckBox(self.tr("Latin characters (accented)")),
        }
        self.preview = QLineEdit()
        self.preview.setReadOnly(True)
        self.strength = StrengthBar()
        again = QPushButton(self.tr("Generate another"))
        again.clicked.connect(lambda *_: self.regenerate())
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        for button in buttons.buttons():
            button.setProperty("tall", True)
        self._ok = buttons.button(QDialogButtonBox.StandardButton.Ok)

        layout = QFormLayout(self)
        layout.addRow(self.tr("Length"), self.length)
        for name, box in self.boxes.items():
            box.setChecked(getattr(defaults, name))
            box.toggled.connect(lambda *_: self.regenerate())
            layout.addRow(box)
        layout.addRow(self.preview)
        layout.addRow(self.strength)
        layout.addRow(again)
        layout.addRow(buttons)
        self.length.valueChanged.connect(lambda *_: self.regenerate())
        self.regenerate()

    def password(self) -> str:
        """Return the password on display."""
        return self.preview.text()

    def regenerate(self) -> None:
        """Generate with the current settings."""
        flags = {name: box.isChecked() for name, box in self.boxes.items()}
        text = ""
        if any(flags.values()):
            options = GeneratorOptions(length=self.length.value(), **flags)
            text = generate_password(options)
        self.preview.setText(text)
        self.strength.set_password(text)
        self._ok.setEnabled(bool(text))
