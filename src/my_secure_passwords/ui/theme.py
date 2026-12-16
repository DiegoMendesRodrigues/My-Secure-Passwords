"""The blue color palette, light or dark as the system asks."""

from string import Template

from PySide6.QtCore import QFile, QObject, Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from my_secure_passwords.ui import resources_rc  # noqa: F401

PRUSSIAN_BLUE = "#13293d"
SAPPHIRE_BLUE = "#006494"
CELADON_BLUE = "#247ba0"
CAROLINA_BLUE = "#1b98e0"
AZURE = "#e8f1f2"

# The other colors are shades of the five above.
# White text is readable on Sapphire and Celadon, not on Carolina, which
# is used for focus borders and dark icons only.
PALETTE = {
    "light": {
        "bg": AZURE,
        "fg": PRUSSIAN_BLUE,
        "panel": "#d5e6ea",
        "field": "#ffffff",
        "border": "#b3ced8",
        "accent": SAPPHIRE_BLUE,
        "hover": PRUSSIAN_BLUE,
        "on_hover": "#ffffff",
        "highlight": CAROLINA_BLUE,
        "tint": "#c3e2f3",
        "muted": "#47637a",
        "icon": SAPPHIRE_BLUE,
        "warning": "#a34a07",
    },
    "dark": {
        "bg": PRUSSIAN_BLUE,
        "fg": AZURE,
        "panel": "#0e2133",
        "field": "#19354d",
        "border": "#2c5874",
        "accent": SAPPHIRE_BLUE,
        "hover": CAROLINA_BLUE,
        "on_hover": PRUSSIAN_BLUE,
        "highlight": CAROLINA_BLUE,
        "tint": "#1f4f70",
        "muted": "#a3bfcc",
        "icon": CAROLINA_BLUE,
        "warning": "#fbbf24",
    },
}


def colors(scheme: Qt.ColorScheme | None = None) -> dict[str, str]:
    """Return the colors in use (light when the scheme is unknown)."""
    if scheme is None:
        scheme = QGuiApplication.styleHints().colorScheme()
    mode = "dark" if scheme == Qt.ColorScheme.Dark else "light"
    return {**PALETTE[mode], "on_accent": "#ffffff"}


def style_sheet(scheme: Qt.ColorScheme) -> str:
    """Return the style sheet of a color scheme."""
    source = QFile(":/styles/app.qss")
    if not source.open(QFile.OpenModeFlag.ReadOnly):
        raise RuntimeError("missing style sheet")
    template = Template(bytes(source.readAll()).decode("utf-8"))
    return template.substitute(colors(scheme))


class Theme(QObject):
    """Restyles the application when the system scheme changes."""

    changed = Signal()

    def refresh(self, *_args: object) -> None:
        """Restyle the application and notify the icon owners."""
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(style_sheet(app.styleHints().colorScheme()))
        self.changed.emit()


theme = Theme()


def apply_theme(app: QApplication) -> None:
    """Style the application now and whenever the system scheme changes."""
    app.styleHints().colorSchemeChanged.connect(
        theme.refresh, Qt.ConnectionType.UniqueConnection
    )
    theme.refresh()
