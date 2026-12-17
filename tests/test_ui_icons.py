"""Tests of the predefined icons and of their drawing."""

from pathlib import Path

import pytest
from PySide6.QtCore import QFile, Qt
from PySide6.QtGui import QColor, QGuiApplication, QIcon

from my_secure_passwords.ui import theme
from my_secure_passwords.ui.icons import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    ICON_NAMES,
    UI_ICON_NAMES,
    app_icon,
    icon,
    menu_icon,
)

ICONS_DIR = Path(__file__).resolve().parents[1] / "assets" / "icons"
SCHEMES = (Qt.ColorScheme.Light, Qt.ColorScheme.Dark)
# Icons of the menu items of the windows and dialogs.
MENU_ICON_NAMES = (
    "folder-open",
    "folder-plus",
    "archive-restore",
    "globe",
    "file-down",
    "file-up",
    "hard-drive-download",
)


class _FakeHints:
    """Stand-in for QStyleHints that reports a fixed color scheme."""

    def __init__(self, scheme: Qt.ColorScheme) -> None:
        self._scheme = scheme

    def colorScheme(self) -> Qt.ColorScheme:
        return self._scheme


@pytest.fixture
def scheme(monkeypatch, qapp):
    """Return a setter that changes the color scheme seen by the icons."""

    def set_scheme(value: Qt.ColorScheme) -> None:
        hints = _FakeHints(value)
        monkeypatch.setattr(QGuiApplication, "styleHints", lambda: hints)

    return set_scheme


def _opaque_colors(qicon: QIcon) -> set[int]:
    """Return the RGB values of every fully opaque pixel of an icon."""
    image = qicon.pixmap(48, 48).toImage()
    colors = set()
    for x in range(image.width()):
        for y in range(image.height()):
            argb = image.pixel(x, y)
            if argb >> 24 == 0xFF:
                colors.add(argb & 0xFFFFFF)
    return colors


def _rgb(hex_color: str) -> int:
    return QColor(hex_color).rgb() & 0xFFFFFF


# Names


def test_there_are_one_hundred_twenty_icons():
    assert len(ICON_NAMES) == 120


def test_icon_names_are_unique():
    assert len(set(ICON_NAMES)) == len(ICON_NAMES)


def test_icon_names_are_lowercase_slugs():
    for name in ICON_NAMES:
        assert name == name.lower()
        assert " " not in name
        assert name.replace("-", "").isalnum(), name


def test_default_icons_are_predefined():
    assert DEFAULT_CATEGORY_ICON in ICON_NAMES
    assert DEFAULT_CREDENTIAL_ICON in ICON_NAMES


def test_button_icons_are_not_offered_for_categories_or_credentials():
    assert set(UI_ICON_NAMES).isdisjoint(ICON_NAMES)
    assert {
        "copy",
        "external-link",
        "eye",
        "eye-off",
        "save",
        "x",
        "folder-plus",
        "user-round-plus",
        "rotate-ccw-key",
        "archive-restore",
        "file-down",
        "file-up",
        "hard-drive-download",
        "info",
        "keyboard",
        "paperclip",
        "refresh-cw",
        "trash",
    } == set(UI_ICON_NAMES)


def test_message_square_is_a_selectable_icon():
    assert "message-square" in ICON_NAMES


# Drawings


def test_every_icon_has_an_svg_file_in_the_assets():
    names = ICON_NAMES + UI_ICON_NAMES
    missing = [
        name for name in names if not (ICONS_DIR / f"{name}.svg").is_file()
    ]
    assert missing == []


def test_every_predefined_icon_has_a_drawing_in_the_resources(qapp):
    missing = [
        name for name in ICON_NAMES if not QFile.exists(f":/icons/{name}.svg")
    ]
    assert missing == []


def test_every_button_icon_has_a_drawing_in_the_resources(qapp):
    missing = [
        name
        for name in UI_ICON_NAMES
        if not QFile.exists(f":/icons/{name}.svg")
    ]
    assert missing == []


@pytest.mark.parametrize("name", ICON_NAMES)
def test_every_predefined_icon_gives_a_non_empty_icon(qapp, name):
    qicon = icon(name)
    assert not qicon.isNull()
    assert not qicon.pixmap(48, 48).isNull()


@pytest.mark.parametrize("name", UI_ICON_NAMES)
def test_every_button_icon_gives_a_non_empty_icon(qapp, name):
    qicon = icon(name, "#ffffff")
    assert not qicon.isNull()
    assert not qicon.pixmap(48, 48).isNull()


@pytest.mark.parametrize("name", MENU_ICON_NAMES)
def test_every_menu_icon_has_a_drawing_in_the_resources(qapp, name):
    assert QFile.exists(f":/icons/{name}.svg")


@pytest.mark.parametrize("name", MENU_ICON_NAMES)
def test_every_menu_icon_gives_a_non_empty_icon(qapp, name):
    qicon = menu_icon(name)
    assert not qicon.isNull()
    assert not qicon.pixmap(48, 48).isNull()


def test_unknown_name_gives_a_letter_tile(qapp):
    qicon = icon("zebra-custom")
    assert not qicon.isNull()
    assert not qicon.pixmap(48, 48).isNull()


# Colors


@pytest.mark.parametrize("name", ICON_NAMES)
def test_every_icon_is_drawn_in_the_icon_color(qapp, scheme, name):
    scheme(Qt.ColorScheme.Light)
    expected = _rgb(theme.colors(Qt.ColorScheme.Light)["icon"])
    assert expected in _opaque_colors(icon(name))


@pytest.mark.parametrize("scheme_value", SCHEMES)
def test_icons_follow_the_scheme(qapp, scheme, scheme_value):
    scheme(scheme_value)
    expected = _rgb(theme.colors(scheme_value)["icon"])
    assert expected in _opaque_colors(icon(ICON_NAMES[0]))


def test_icon_color_changes_with_the_scheme(qapp, scheme):
    scheme(Qt.ColorScheme.Light)
    first = _opaque_colors(icon(ICON_NAMES[0]))
    scheme(Qt.ColorScheme.Dark)
    second = _opaque_colors(icon(ICON_NAMES[0]))
    assert first != second


def test_explicit_color_overrides_the_theme(qapp, scheme):
    scheme(Qt.ColorScheme.Dark)
    assert _rgb("#ffffff") in _opaque_colors(icon("copy", "#ffffff"))


def test_letter_tile_uses_the_icon_color(qapp, scheme):
    scheme(Qt.ColorScheme.Dark)
    expected = _rgb(theme.colors(Qt.ColorScheme.Dark)["icon"])
    assert expected in _opaque_colors(icon("zebra-custom"))


def test_app_icon_is_in_the_resources(qapp):
    """The application icon loads with a transparent corner."""
    image = app_icon().pixmap(256, 256).toImage()

    assert not app_icon().isNull()
    assert image.pixelColor(0, 0).alpha() == 0
    assert image.pixelColor(image.width() // 2, image.height() // 6).alpha()
