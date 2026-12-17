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
_BLUE = {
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
_GREEN = {
    "light": {
        "bg": "#edf5ee",
        "fg": "#12301a",
        "panel": "#d6e8d9",
        "field": "#ffffff",
        "border": "#b5d1ba",
        "accent": "#2e7d32",
        "hover": "#12301a",
        "on_hover": "#ffffff",
        "highlight": "#43a047",
        "tint": "#c8e6c9",
        "muted": "#4a6b50",
        "icon": "#2e7d32",
        "warning": "#a34a07",
    },
    "dark": {
        "bg": "#12301a",
        "fg": "#edf5ee",
        "panel": "#0c2213",
        "field": "#1a4126",
        "border": "#2f6b40",
        "accent": "#2e7d32",
        "hover": "#66bb6a",
        "on_hover": "#12301a",
        "highlight": "#66bb6a",
        "tint": "#25573a",
        "muted": "#a8c8ae",
        "icon": "#66bb6a",
        "warning": "#fbbf24",
    },
}
_RED = {
    "light": {
        "bg": "#f7eded",
        "fg": "#3a1212",
        "panel": "#ecd5d5",
        "field": "#ffffff",
        "border": "#d8b3b3",
        "accent": "#b3261e",
        "hover": "#3a1212",
        "on_hover": "#ffffff",
        "highlight": "#e0463c",
        "tint": "#f4c9c6",
        "muted": "#7a4747",
        "icon": "#b3261e",
        "warning": "#7a4a00",
    },
    "dark": {
        "bg": "#3a1212",
        "fg": "#f7eded",
        "panel": "#2a0c0c",
        "field": "#4d1a1a",
        "border": "#7a2d2d",
        "accent": "#b3261e",
        "hover": "#ef6a60",
        "on_hover": "#3a1212",
        "highlight": "#ef6a60",
        "tint": "#6b2424",
        "muted": "#d1a8a8",
        "icon": "#ef6a60",
        "warning": "#fbbf24",
    },
}
_CHARCOAL = {
    "light": {
        "bg": "#eceeef",
        "fg": "#1f2427",
        "panel": "#dcdfe1",
        "field": "#ffffff",
        "border": "#bcc2c6",
        "accent": "#3b4348",
        "hover": "#1f2427",
        "on_hover": "#ffffff",
        "highlight": "#6b7780",
        "tint": "#cfd5d9",
        "muted": "#596268",
        "icon": "#3b4348",
        "warning": "#a34a07",
    },
    "dark": {
        "bg": "#1f2427",
        "fg": "#eceeef",
        "panel": "#171b1d",
        "field": "#2b3236",
        "border": "#444d53",
        "accent": "#4b565d",
        "hover": "#9aa7af",
        "on_hover": "#1f2427",
        "highlight": "#9aa7af",
        "tint": "#39434a",
        "muted": "#aeb7bd",
        "icon": "#9aa7af",
        "warning": "#fbbf24",
    },
}

#: The color schemes the user can choose, by name.
SCHEMES = {
    "blue": _BLUE,
    "green": _GREEN,
    "red": _RED,
    "charcoal": _CHARCOAL,
}
DEFAULT_SCHEME = "blue"
PALETTE = _BLUE

_state = {"scheme": DEFAULT_SCHEME}


def set_scheme(name: str) -> None:
    """Choose the color scheme by name; an unknown name means blue."""
    _state["scheme"] = name if name in SCHEMES else DEFAULT_SCHEME


def scheme_name() -> str:
    """Return the name of the color scheme in use."""
    return _state["scheme"]


def colors(scheme: Qt.ColorScheme | None = None) -> dict[str, str]:
    """Return the colors in use (light when the scheme is unknown)."""
    if scheme is None:
        scheme = QGuiApplication.styleHints().colorScheme()
    mode = "dark" if scheme == Qt.ColorScheme.Dark else "light"
    return {
        **SCHEMES[_state["scheme"]][mode],
        "on_accent": "#ffffff",
        # Text of the selected category: black on light, as light on dark.
        "selected_text": "#000000" if mode == "light" else "#ffffff",
        # Expired credentials; readable on the light and the dark panels.
        "danger": "#ff8a80" if mode == "dark" else "#c62828",
    }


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
