"""The preferences of the user: appearance and language."""

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication

from my_secure_passwords.ui import theme as theme_module
from my_secure_passwords.ui.capture_guard import guard as capture_guard
from my_secure_passwords.ui.i18n import (
    LANGUAGES,
    install_translators,
    language_for,
)
from my_secure_passwords.ui.theme import SCHEMES, theme

_MODE = "ui/mode"
_COLOR = "ui/color"
_LANGUAGE = "ui/language"
_PROTECT = "security/protect"
MODES = ("system", "light", "dark")
_QT_MODES = {
    "system": Qt.ColorScheme.Unknown,
    "light": Qt.ColorScheme.Light,
    "dark": Qt.ColorScheme.Dark,
}


class Preferences:
    """Read, store and apply the preferences kept in ``QSettings``."""

    def __init__(self, settings: QSettings) -> None:
        self._settings = settings

    def mode(self) -> str:
        """Return ``system``, ``light`` or ``dark``."""
        value = self._settings.value(_MODE)
        return value if value in MODES else "system"

    def color(self) -> str:
        """Return the name of the color scheme."""
        value = self._settings.value(_COLOR)
        return value if value in SCHEMES else theme_module.DEFAULT_SCHEME

    def language(self) -> str:
        """Return ``system`` or a language code."""
        value = self._settings.value(_LANGUAGE)
        return value if value in LANGUAGES else "system"

    def protect(self) -> bool:
        """Tell whether captures and memory reads are blocked (default)."""
        value = self._settings.value(_PROTECT)
        return str(value).lower() not in ("false", "0")

    def set_protect(self, enabled: bool) -> None:
        """Choose whether captures and memory reads are blocked."""
        self._settings.setValue(_PROTECT, bool(enabled))

    def store(self, mode: str, color: str, language: str) -> None:
        """Store the choices; unknown values mean the defaults."""
        self._settings.setValue(_MODE, mode if mode in MODES else "system")
        self._settings.setValue(
            _COLOR, color if color in SCHEMES else theme_module.DEFAULT_SCHEME
        )
        self._settings.setValue(
            _LANGUAGE, language if language in LANGUAGES else "system"
        )

    def apply(self, app: QApplication) -> None:
        """Apply the stored choices to the whole application."""
        language = self.language()
        install_translators(app, None if language == "system" else language)
        theme_module.set_scheme(self.color())
        app.styleHints().setColorScheme(_QT_MODES[self.mode()])
        theme.refresh()
        capture_guard.set_enabled(self.protect())


def system_language() -> str:
    """Return the language the interface uses when set to follow the system."""
    from PySide6.QtCore import QLocale

    return language_for(QLocale.system().uiLanguages())
