"""Tests of the blue theme, its colors and its style sheets."""

import inspect
import re

import pytest
from PySide6.QtCore import QFile, QObject, QPoint, QSettings, Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton, QWidget

from my_secure_passwords.ui import theme

SCHEMES = (Qt.ColorScheme.Light, Qt.ColorScheme.Dark)
MODES = ("light", "dark")
COLOR_KEYS = {
    "bg",
    "fg",
    "panel",
    "field",
    "border",
    "accent",
    "hover",
    "on_hover",
    "highlight",
    "tint",
    "muted",
    "icon",
    "warning",
}
HEX_COLOR = re.compile(r"#[0-9a-f]{6}")
MIN_CONTRAST = 4.5
# HSV saturation of the accent colors; a vibrant color is far from gray.
MIN_SATURATION = 0.6
# The five colors of the palette chosen by the user, as hex values.
IMAGE_COLORS = {
    "prussian": "#13293d",
    "sapphire": "#006494",
    "celadon": "#247ba0",
    "carolina": "#1b98e0",
    "azure": "#e8f1f2",
}
# Names of the palette that were removed; none of them may remain.
REMOVED_NAMES = (
    "PALETTES",
    "DEFAULT_PALETTE",
    "set_palette",
    "PaletteButton",
)
OLD_PREFERENCES = ("blue", "green", "teal", "violet", "rose", "neon")


class _FakeHints(QObject):
    """Stand-in for QStyleHints whose scheme the test can change."""

    colorSchemeChanged = Signal(object)

    def __init__(self, scheme: Qt.ColorScheme) -> None:
        super().__init__()
        self.scheme = scheme

    def colorScheme(self) -> Qt.ColorScheme:
        return self.scheme


def _luminance(hex_color: str) -> float:
    """Return the relative luminance of a color, as defined by WCAG."""
    channels = []
    for start in (1, 3, 5):
        value = int(hex_color[start : start + 2], 16) / 255
        if value <= 0.03928:
            channels.append(value / 12.92)
        else:
            channels.append(((value + 0.055) / 1.055) ** 2.4)
    red, green, blue = channels
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    """Return the WCAG contrast ratio between two colors."""
    lighter, darker = sorted(
        (_luminance(first), _luminance(second)), reverse=True
    )
    return (lighter + 0.05) / (darker + 0.05)


def _saturation(hex_color: str) -> float:
    """Return the HSV saturation of a color, from 0 (gray) to 1."""
    channels = [int(hex_color[start : start + 2], 16) for start in (1, 3, 5)]
    highest, lowest = max(channels), min(channels)
    return (highest - lowest) / highest


def _rules(sheet: str) -> str:
    """Return the style sheet without its comments."""
    return re.sub(r"/\*.*?\*/", "", sheet, flags=re.DOTALL)


@pytest.fixture
def settings(tmp_path):
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(str(tmp_path / "palette.ini"), QSettings.Format.IniFormat)


@pytest.fixture
def fake_hints(monkeypatch, qapp):
    """Replace the system color scheme reported to the application."""
    hints = _FakeHints(Qt.ColorScheme.Light)
    monkeypatch.setattr(
        QGuiApplication, "styleHints", lambda *_args, **_kwargs: hints
    )
    return hints


# Palette definitions


def test_palette_has_a_light_and_a_dark_mode():
    assert set(theme.PALETTE) == set(MODES)


def test_palette_defines_every_color_as_hex():
    for mode in MODES:
        colors = theme.PALETTE[mode]
        assert set(colors) == COLOR_KEYS, mode
        for key, value in colors.items():
            assert HEX_COLOR.fullmatch(value), (mode, key)


def test_the_five_colors_are_the_chosen_ones():
    assert theme.PRUSSIAN_BLUE == IMAGE_COLORS["prussian"]
    assert theme.SAPPHIRE_BLUE == IMAGE_COLORS["sapphire"]
    assert theme.CELADON_BLUE == IMAGE_COLORS["celadon"]
    assert theme.CAROLINA_BLUE == IMAGE_COLORS["carolina"]
    assert theme.AZURE == IMAGE_COLORS["azure"]


def test_light_mode_uses_the_chosen_colors():
    light = theme.PALETTE["light"]
    assert light["bg"] == IMAGE_COLORS["azure"]
    assert light["fg"] == IMAGE_COLORS["prussian"]
    assert light["accent"] == IMAGE_COLORS["sapphire"]
    assert light["hover"] == IMAGE_COLORS["prussian"]
    assert light["on_hover"] == "#ffffff"
    assert light["highlight"] == IMAGE_COLORS["carolina"]


def test_dark_mode_uses_the_chosen_colors():
    dark = theme.PALETTE["dark"]
    assert dark["bg"] == IMAGE_COLORS["prussian"]
    assert dark["fg"] == IMAGE_COLORS["azure"]
    assert dark["hover"] == IMAGE_COLORS["carolina"]
    assert dark["on_hover"] == IMAGE_COLORS["prussian"]


@pytest.mark.parametrize("mode", MODES)
def test_light_and_dark_modes_differ(mode):
    light = theme.PALETTE["light"]
    dark = theme.PALETTE["dark"]
    assert light["bg"] != dark["bg"]
    assert light["fg"] != dark["fg"]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", ("accent", "hover"))
def test_accent_colors_are_vibrant(mode, key):
    value = theme.PALETTE[mode][key]
    assert _saturation(value) >= MIN_SATURATION, (mode, key)


def test_colors_include_the_warning_color_of_each_mode():
    light = theme.colors(Qt.ColorScheme.Light)
    dark = theme.colors(Qt.ColorScheme.Dark)
    assert light["warning"] != dark["warning"]
    assert light["on_accent"] == dark["on_accent"] == "#ffffff"


def test_colors_of_unknown_scheme_are_the_light_ones():
    assert theme.colors(Qt.ColorScheme.Unknown) == theme.colors(
        Qt.ColorScheme.Light
    )


def test_colors_follow_the_scheme():
    light = theme.colors(Qt.ColorScheme.Light)
    dark = theme.colors(Qt.ColorScheme.Dark)
    assert light["bg"] != dark["bg"]


def test_colors_without_a_scheme_follow_the_system(fake_hints):
    fake_hints.scheme = Qt.ColorScheme.Dark
    assert theme.colors() == theme.colors(Qt.ColorScheme.Dark)
    fake_hints.scheme = Qt.ColorScheme.Light
    assert theme.colors() == theme.colors(Qt.ColorScheme.Light)


# Contrast


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_contrast_on_background(scheme):
    colors = theme.colors(scheme)
    ratio = _contrast(colors["fg"], colors["bg"])
    assert ratio >= MIN_CONTRAST, (scheme, ratio)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_contrast_on_tint(scheme):
    colors = theme.colors(scheme)
    ratio = _contrast(colors["fg"], colors["tint"])
    assert ratio >= MIN_CONTRAST, (scheme, ratio)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_on_accent_contrast(scheme):
    colors = theme.colors(scheme)
    ratio = _contrast(colors["on_accent"], colors["accent"])
    assert ratio >= MIN_CONTRAST, (scheme, ratio)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_on_hover_contrast(scheme):
    colors = theme.colors(scheme)
    ratio = _contrast(colors["on_hover"], colors["hover"])
    assert ratio >= MIN_CONTRAST, (scheme, ratio)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_hover_color_differs_from_the_accent(scheme):
    colors = theme.colors(scheme)
    assert colors["hover"] != colors["accent"]


# Hover rendering


@pytest.mark.parametrize("scheme", SCHEMES)
def test_hover_rule_uses_the_hover_and_on_hover_colors(qapp, scheme):
    sheet = _rules(theme.style_sheet(scheme))
    colors = theme.colors(scheme)
    rule = re.search(
        r"QToolButton:hover, QPushButton:hover \{([^}]*)\}", sheet
    )
    assert rule, "missing QToolButton:hover/QPushButton:hover rule"
    assert f"background: {colors['hover']}" in rule.group(1)
    assert f"color: {colors['on_hover']}" in rule.group(1)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_hovered_button_takes_the_hover_color(qapp, qtbot, scheme):
    qapp.setStyleSheet(theme.style_sheet(scheme))
    colors = theme.colors(scheme)
    button = QPushButton("Save")
    qtbot.addWidget(button)
    button.setGeometry(10, 10, 120, 30)
    button.show()
    qtbot.waitExposed(button)
    # Above the text, in the middle of the button.
    point = QPoint(button.width() // 2, 3)
    # Moving the pointer to another widget ends a hover left over from a
    # previous test, since the button itself cannot send its own leave.
    other = QWidget()
    qtbot.addWidget(other)
    other.setGeometry(200, 10, 50, 30)
    other.show()
    QTest.mouseMove(other, QPoint(5, 5))
    normal = button.grab().toImage().pixelColor(point)
    QTest.mouseMove(button, point)
    qtbot.waitUntil(button.underMouse, timeout=1000)
    hovered = button.grab().toImage().pixelColor(point)
    assert normal.name() == colors["accent"]
    assert hovered.name() == colors["hover"]
    assert hovered != normal


# Style sheets


@pytest.mark.parametrize("scheme", SCHEMES)
def test_style_sheet_resolves_every_placeholder(qapp, scheme):
    sheet = theme.style_sheet(scheme)
    assert "$" not in sheet
    assert theme.colors(scheme)["bg"] in sheet


def test_light_and_dark_style_sheets_are_loaded(qapp):
    assert theme.style_sheet(Qt.ColorScheme.Light).strip()
    assert theme.style_sheet(Qt.ColorScheme.Dark).strip()


def test_dark_and_light_style_sheets_differ(qapp):
    assert theme.style_sheet(Qt.ColorScheme.Dark) != theme.style_sheet(
        Qt.ColorScheme.Light
    )


def test_unknown_scheme_uses_the_light_style_sheet(qapp):
    assert theme.style_sheet(Qt.ColorScheme.Unknown) == theme.style_sheet(
        Qt.ColorScheme.Light
    )


def test_style_sheet_has_no_rule_for_context_menus(qapp):
    for scheme in SCHEMES:
        assert "QMenu" not in _rules(theme.style_sheet(scheme))


def test_style_sheet_has_no_generic_widget_selector(qapp):
    generic = re.compile(r"(?m)^\s*QWidget\s*[{,:]")
    for scheme in SCHEMES:
        assert not generic.search(_rules(theme.style_sheet(scheme)))


@pytest.mark.parametrize("scheme", SCHEMES)
def test_window_text_keeps_the_foreground_color(qapp, scheme):
    sheet = _rules(theme.style_sheet(scheme))
    fg = theme.colors(scheme)["fg"]
    window_rule = re.search(r"QMainWindow, QDialog \{([^}]*)\}", sheet)
    assert window_rule, "missing QMainWindow/QDialog rule"
    assert f"color: {fg}" in window_rule.group(1)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_combo_box_arrow_area_uses_the_accent_color(qapp, scheme):
    sheet = _rules(theme.style_sheet(scheme))
    accent = theme.colors(scheme)["accent"]
    drop = re.search(r"QComboBox::drop-down \{([^}]*)\}", sheet)
    assert drop, "missing QComboBox::drop-down rule"
    assert f"background: {accent}" in drop.group(1)


def test_combo_box_arrow_is_the_bundled_chevron(qapp):
    sheet = _rules(theme.style_sheet(Qt.ColorScheme.Light))
    arrow = re.search(r"QComboBox::down-arrow \{([^}]*)\}", sheet)
    assert arrow, "missing QComboBox::down-arrow rule"
    assert "url(:/styles/chevron-down.svg)" in arrow.group(1)
    source = QFile(":/styles/chevron-down.svg")
    assert source.open(QFile.OpenModeFlag.ReadOnly)
    assert b"<svg" in bytes(source.readAll())


# Applying the theme


def test_removed_palette_names_are_gone():
    for name in REMOVED_NAMES:
        assert not hasattr(theme, name), name
    assert not hasattr(theme.theme, "palette")
    assert not hasattr(theme.theme, "set_palette")


def test_apply_theme_takes_only_the_application():
    parameters = inspect.signature(theme.apply_theme).parameters
    assert list(parameters) == ["app"]


def test_apply_theme_follows_the_current_scheme(qapp):
    theme.apply_theme(qapp)
    scheme = qapp.styleHints().colorScheme()
    assert qapp.styleSheet() == theme.style_sheet(scheme)


def test_apply_theme_switches_when_the_system_scheme_changes(qapp, fake_hints):
    theme.apply_theme(qapp)
    fake_hints.scheme = Qt.ColorScheme.Dark
    fake_hints.colorSchemeChanged.emit(Qt.ColorScheme.Dark)
    assert qapp.styleSheet() == theme.style_sheet(Qt.ColorScheme.Dark)
    fake_hints.scheme = Qt.ColorScheme.Light
    fake_hints.colorSchemeChanged.emit(Qt.ColorScheme.Light)
    assert qapp.styleSheet() == theme.style_sheet(Qt.ColorScheme.Light)


def test_scheme_change_notifies_the_icon_owners(qapp, fake_hints, qtbot):
    theme.apply_theme(qapp)
    fake_hints.scheme = Qt.ColorScheme.Dark
    with qtbot.waitSignal(theme.theme.changed, timeout=1000):
        fake_hints.colorSchemeChanged.emit(Qt.ColorScheme.Dark)


@pytest.mark.parametrize("saved", OLD_PREFERENCES)
def test_old_palette_preference_does_not_change_the_theme(
    qapp, settings, saved
):
    theme.apply_theme(qapp)
    expected = qapp.styleSheet()
    expected_colors = theme.colors()
    settings.setValue("ui/palette", saved)
    settings.sync()
    theme.apply_theme(qapp)
    assert qapp.styleSheet() == expected
    assert theme.colors() == expected_colors
    scheme = qapp.styleHints().colorScheme()
    assert qapp.styleSheet() == theme.style_sheet(scheme)


# Selected items of the lists and trees


@pytest.mark.parametrize(
    ("scheme", "text"),
    [(Qt.ColorScheme.Light, "#000000"), (Qt.ColorScheme.Dark, "#ffffff")],
)
def test_selected_item_text_uses_the_selected_text_color(qapp, scheme, text):
    sheet = _rules(theme.style_sheet(scheme))
    rule = re.search(
        r"QTreeWidget::item:selected, QListWidget::item:selected \{([^}]*)\}",
        sheet,
    )
    assert rule, "missing QTreeWidget/QListWidget selected item rule"
    assert f"color: {text}" in rule.group(1)
    assert theme.colors(scheme)["selected_text"] == text
