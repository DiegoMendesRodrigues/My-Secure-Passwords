"""Preferences: appearance, language and the master password."""

from PySide6.QtCore import QSize, Signal
from PySide6.QtGui import QColor, QIcon, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPushButton,
    QWidget,
)

from my_secure_passwords.ui.preferences import (
    MODES,
    SSH_CHOICES,
    Preferences,
)
from my_secure_passwords.ui.theme import SCHEMES
from my_secure_passwords.utils import agent_channel


def _swatch(color: str) -> QIcon:
    pixmap = QPixmap(16, 16)
    pixmap.fill(QColor(color))
    return QIcon(pixmap)


class PreferencesDialog(QDialog):
    """Choose the theme, the color and the language; change the password."""

    password_requested = Signal()
    browser_requested = Signal()

    def __init__(
        self, preferences: Preferences, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Preferences"))
        self.setMinimumWidth(560)
        self.mode = QComboBox()
        for code, text in (
            ("system", self.tr("Follow the system")),
            ("light", self.tr("Light")),
            ("dark", self.tr("Dark")),
        ):
            self.mode.addItem(text, code)
        self.color = QComboBox()
        self.color.setIconSize(QSize(16, 16))
        for code, text in (
            ("blue", self.tr("Blue")),
            ("green", self.tr("Green")),
            ("red", self.tr("Red")),
            ("charcoal", self.tr("Dark gray")),
        ):
            self.color.addItem(_swatch(SCHEMES[code]["light"]["accent"]), text)
            self.color.setItemData(self.color.count() - 1, code)
        self.language = QComboBox()
        # Languages are shown in their own name, whatever the interface is.
        for code, text in (
            ("system", self.tr("Follow the system")),
            ("en", "English"),
            ("pt_BR", "Português (Brasil)"),
            ("pt_PT", "Português (Portugal)"),
            ("es", "Español"),
            ("fr", "Français"),
            ("de", "Deutsch"),
        ):
            self.language.addItem(text, code)
        self._select(self.mode, preferences.mode())
        self._select(self.color, preferences.color())
        self._select(self.language, preferences.language())
        self.protect = QCheckBox(
            self.tr("Block screen capture and reading of the memory")
        )
        self.protect.setToolTip(
            self.tr(
                "Keeps the windows out of screenshots and screen sharing "
                "and stops other programs from reading the memory of the "
                "application. The memory protection starts the next time "
                "the application opens."
            )
        )
        self.protect.setChecked(preferences.protect())
        self.ssh_agent = QCheckBox(
            self.tr("Serve my SSH keys while the vault is open")
        )
        self.ssh_agent.setToolTip(
            self.tr(
                "Programs such as ssh and git can ask this application to "
                "sign in with the keys of the SSH keys credentials. Each "
                "use asks for your permission, and the keys never leave "
                "the application."
            )
        )
        self.ssh_agent.setChecked(preferences.ssh_agent())
        self.ssh_minutes = QComboBox()
        for minutes in SSH_CHOICES:
            self.ssh_minutes.addItem(
                self.tr("{0} minutes").format(minutes), minutes
            )
        self._select(self.ssh_minutes, preferences.ssh_minutes())
        self.ssh_location = QLineEdit(agent_channel.default_location())
        self.ssh_location.setReadOnly(True)
        self.ssh_location.setToolTip(
            self.tr(
                "Point the SSH client here: IdentityAgent in ~/.ssh/config "
                "on Windows, or SSH_AUTH_SOCK on Linux."
            )
        )
        self.password_button = QPushButton(self.tr("Change master password…"))
        self.password_button.setProperty("tall", True)
        self.password_button.clicked.connect(self.password_requested.emit)
        self.browser_button = QPushButton(self.tr("Browser integration…"))
        self.browser_button.setProperty("tall", True)
        self.browser_button.clicked.connect(self.browser_requested.emit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        for button in buttons.buttons():
            button.setProperty("tall", True)
        buttons.button(QDialogButtonBox.StandardButton.Save).setText(
            self.tr("Save")
        )
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            self.tr("Cancel")
        )
        layout = QFormLayout(self)
        layout.addRow(self.tr("Theme"), self.mode)
        layout.addRow(self.tr("Color"), self.color)
        layout.addRow(self.tr("Language"), self.language)
        layout.addRow(self.tr("Security"), self.protect)
        layout.addRow(self.tr("SSH agent"), self.ssh_agent)
        layout.addRow(self.tr("Allow a key for"), self.ssh_minutes)
        layout.addRow(self.tr("Agent address"), self.ssh_location)
        layout.addRow(self.tr("Browser"), self.browser_button)
        layout.addRow(self.tr("Master password"), self.password_button)
        layout.addRow(buttons)

    @staticmethod
    def _select(box: QComboBox, code: str) -> None:
        for index in range(box.count()):
            if box.itemData(index) == code:
                box.setCurrentIndex(index)
                return

    def choices(self) -> tuple[str, str, str]:
        """Return the chosen ``(mode, color, language)`` codes."""
        mode = self.mode.currentData()
        return (
            mode if mode in MODES else "system",
            str(self.color.currentData()),
            str(self.language.currentData()),
        )
