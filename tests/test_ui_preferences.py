"""Tests of the preferences: appearance, language and their storage."""

from pathlib import Path

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication, QDialog

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import app_controller, theme
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.preferences import Preferences, system_language
from my_secure_passwords.ui.shortcuts import shortcuts
from my_secure_passwords.ui.theme import DEFAULT_SCHEME, SCHEMES
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.preferences_dialog import PreferencesDialog
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
COLORS = ("blue", "green", "red", "charcoal")
MODES = ("light", "dark")
FILE_MENU = {
    "en": "File",
    "pt_BR": "Arquivo",
    "pt_PT": "Ficheiro",
    "es": "Archivo",
    "fr": "Fichier",
    "de": "Datei",
}
DEFAULTS = ("system", "blue", "system")


class _FakeBoard:
    """Stand-in for the system clipboard that keeps the text in memory."""

    def __init__(self) -> None:
        self.value = ""

    def setMimeData(self, data) -> None:
        self.value = data.text()

    def setText(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


@pytest.fixture(autouse=True)
def restore_appearance(qapp):
    """Put back the color scheme, the Qt scheme, the language and the
    shortcuts after each test, so that no test leaks into another one.
    """
    yield
    theme.set_scheme(DEFAULT_SCHEME)
    qapp.styleHints().setColorScheme(Qt.ColorScheme.Unknown)
    install_translators(qapp, "en")
    shortcuts.bind(None)


class _HintsSpy:
    """Record the color schemes asked of the style hints.

    The offscreen platform used by the tests does not report a forced
    scheme, so the requests are checked instead of ``colorScheme()``.
    """

    def __init__(self, real) -> None:
        self._real = real
        self.requested = []

    def setColorScheme(self, scheme) -> None:
        self.requested.append(scheme)
        self._real.setColorScheme(scheme)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.fixture
def hints(qapp, monkeypatch) -> _HintsSpy:
    spy = _HintsSpy(qapp.styleHints())
    monkeypatch.setattr(qapp, "styleHints", lambda: spy)
    return spy


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


def _read(settings: QSettings) -> tuple[str, str, str]:
    prefs = Preferences(settings)
    return prefs.mode(), prefs.color(), prefs.language()


def _pick(box, code: str) -> None:
    box.setCurrentIndex(box.findData(code))


def _answer(monkeypatch, choices=None, accepted=True, password=False):
    """Replace the modal Preferences window by a function.

    The function chooses ``(mode, color, language)``, optionally clicks the
    change password button, and returns the answer.
    """

    def fake_exec(self, *args, **kwargs):
        if choices is not None:
            mode, color, language = choices
            _pick(self.mode, mode)
            _pick(self.color, color)
            _pick(self.language, language)
        if password:
            self.password_button.click()
        if accepted:
            return QDialog.DialogCode.Accepted
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(PreferencesDialog, "exec", fake_exec)


# Preferences: defaults and storage


def test_defaults_follow_the_system_and_use_blue(settings):
    assert _read(settings) == DEFAULTS


def test_invalid_stored_values_fall_back_to_the_defaults(settings):
    settings.setValue("ui/mode", "neon")
    settings.setValue("ui/color", "pink")
    settings.setValue("ui/language", "it")

    assert _read(settings) == DEFAULTS


def test_unknown_choices_are_stored_as_the_defaults(settings):
    Preferences(settings).store("neon", "pink", "it")

    assert _read(settings) == DEFAULTS


@pytest.mark.parametrize(
    ("mode", "color", "language"),
    [
        ("light", "blue", "en"),
        ("dark", "green", "pt_BR"),
        ("light", "red", "pt_PT"),
        ("system", "red", "es"),
        ("dark", "green", "fr"),
        ("light", "charcoal", "de"),
        ("dark", "charcoal", "system"),
    ],
)
def test_choices_survive_a_round_trip_through_a_file(
    tmp_path, settings, mode, color, language
):
    Preferences(settings).store(mode, color, language)
    settings.sync()

    reopened = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    assert _read(reopened) == (mode, color, language)


# Preferences: applying them


def test_apply_sets_the_color_scheme_and_the_language(settings, qapp, hints):
    Preferences(settings).store("light", "green", "es")

    Preferences(settings).apply(qapp)

    assert theme.scheme_name() == "green"
    assert QApplication.translate("MainWindow", "File") == "Archivo"
    assert hints.requested[-1] == Qt.ColorScheme.Light


def test_apply_dark_mode_forces_the_dark_scheme(settings, qapp, hints):
    Preferences(settings).store("dark", "blue", "en")

    Preferences(settings).apply(qapp)

    assert hints.requested[-1] == Qt.ColorScheme.Dark


@pytest.mark.parametrize("color", COLORS)
def test_apply_names_each_color_scheme(settings, qapp, color):
    Preferences(settings).store("light", color, "en")

    Preferences(settings).apply(qapp)

    assert theme.scheme_name() == color


def test_system_mode_returns_to_the_scheme_of_the_system(
    settings, qapp, hints
):
    Preferences(settings).store("dark", "blue", "en")
    Preferences(settings).apply(qapp)
    assert hints.requested[-1] == Qt.ColorScheme.Dark

    Preferences(settings).store("system", "blue", "en")
    Preferences(settings).apply(qapp)

    assert hints.requested[-1] == Qt.ColorScheme.Unknown


def test_system_language_returns_to_the_language_of_the_system(settings, qapp):
    Preferences(settings).store("system", "blue", "es")
    Preferences(settings).apply(qapp)
    assert QApplication.translate("MainWindow", "File") == FILE_MENU["es"]

    Preferences(settings).store("system", "blue", "system")
    Preferences(settings).apply(qapp)

    assert (
        QApplication.translate("MainWindow", "File")
        == FILE_MENU[system_language()]
    )


# Color schemes: the same keys and enough contrast


def _luminance(color: str) -> float:
    """Return the relative luminance of a ``#rrggbb`` color (WCAG 2.x)."""
    channels = []
    for start in (1, 3, 5):
        value = int(color[start : start + 2], 16) / 255
        if value <= 0.03928:
            channels.append(value / 12.92)
        else:
            channels.append(((value + 0.055) / 1.055) ** 2.4)
    red, green, blue = channels
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    """Return the WCAG contrast ratio of two colors."""
    light, dark = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def test_every_scheme_has_the_same_keys_in_light_and_dark():
    expected = set(SCHEMES["blue"]["light"])

    for name in COLORS:
        for mode in MODES:
            assert set(SCHEMES[name][mode]) == expected, (name, mode)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("color", COLORS)
def test_white_text_on_the_accent_is_readable(color, mode):
    accent = SCHEMES[color][mode]["accent"]

    assert _contrast("#ffffff", accent) >= 4.5, (color, mode)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("color", COLORS)
def test_text_on_the_background_has_high_contrast(color, mode):
    palette = SCHEMES[color][mode]

    assert _contrast(palette["fg"], palette["bg"]) >= 7, (color, mode)


# PreferencesDialog


@pytest.fixture
def dialog(qtbot, settings):
    Preferences(settings).store("dark", "red", "pt_BR")
    window = PreferencesDialog(Preferences(settings))
    qtbot.addWidget(window)
    return window


def test_dialog_offers_every_choice(dialog):
    assert [dialog.mode.itemData(i) for i in range(dialog.mode.count())] == [
        "system",
        "light",
        "dark",
    ]
    assert [
        dialog.color.itemData(i) for i in range(dialog.color.count())
    ] == list(COLORS)
    assert [
        dialog.language.itemData(i) for i in range(dialog.language.count())
    ] == ["system", "en", "pt_BR", "pt_PT", "es", "fr", "de"]


def test_dialog_offers_the_languages_in_their_own_names(dialog):
    names = [
        dialog.language.itemText(i) for i in range(dialog.language.count())
    ]
    assert names == [
        "Follow the system",
        "English",
        "Português (Brasil)",
        "Português (Portugal)",
        "Español",
        "Français",
        "Deutsch",
    ]


def test_dialog_starts_with_the_stored_choices(dialog):
    assert dialog.choices() == ("dark", "red", "pt_BR")
    assert dialog.mode.currentData() == "dark"
    assert dialog.color.currentData() == "red"
    assert dialog.language.currentData() == "pt_BR"


@pytest.mark.parametrize("language", ["pt_PT", "fr", "de"])
def test_dialog_starts_with_each_new_stored_language(
    qtbot, settings, language
):
    Preferences(settings).store("dark", "red", language)
    window = PreferencesDialog(Preferences(settings))
    qtbot.addWidget(window)

    assert window.choices() == ("dark", "red", language)
    assert window.language.currentData() == language


def test_choices_returns_the_selected_codes(dialog):
    _pick(dialog.mode, "light")
    _pick(dialog.color, "charcoal")
    _pick(dialog.language, "es")

    assert dialog.choices() == ("light", "charcoal", "es")


@pytest.mark.parametrize("language", ["pt_PT", "fr", "de"])
def test_choices_returns_each_new_language(dialog, language):
    _pick(dialog.language, language)

    assert dialog.choices() == ("dark", "red", language)


def test_password_button_asks_for_a_new_master_password(qtbot, dialog):
    with qtbot.waitSignal(dialog.password_requested, timeout=1000):
        dialog.password_button.click()


# MainWindow.show_preferences


@pytest.fixture
def vault(tmp_path: Path, kdf) -> Path:
    path = tmp_path / "Documents" / "My Secure Passwords" / "vault.msp"
    path.parent.mkdir(parents=True)
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()
    return path


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "other.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def window(qtbot, service, settings):
    prefs = Preferences(settings)
    main = MainWindow(
        Session(service),
        SecretClipboard(clipboard=_FakeBoard()),
        preferences=prefs,
    )
    qtbot.addWidget(main)
    yield main
    main.wipe()


def test_show_preferences_stores_the_choices(
    window, settings, monkeypatch, qtbot
):
    _answer(monkeypatch, ("dark", "green", "es"))

    with qtbot.waitSignal(window.preferences_changed, timeout=1000):
        window.show_preferences()

    assert _read(settings) == ("dark", "green", "es")


def test_cancelled_preferences_change_nothing(window, settings, monkeypatch):
    _answer(monkeypatch, ("dark", "green", "es"), accepted=False)
    announced = []
    window.preferences_changed.connect(lambda: announced.append(True))

    window.show_preferences()

    assert announced == []
    assert _read(settings) == DEFAULTS


def test_password_button_of_preferences_opens_the_password_change(
    window, monkeypatch
):
    asked = []
    monkeypatch.setattr(
        MainWindow, "change_password", lambda self: asked.append(self)
    )
    _answer(monkeypatch, accepted=False, password=True)

    window.show_preferences()

    assert asked == [window]


# AppController


@pytest.fixture
def controller(qapp, settings, kdf, vault, monkeypatch):
    monkeypatch.setattr(app_controller, "default_vault_path", lambda: vault)
    instance = AppController(qapp, settings, kdf)
    yield instance
    instance._release()
    if instance.window is not None:
        instance.window.close()
        instance.window = None
    if instance.unlock_dialog is not None:
        instance.unlock_dialog.close()
    qapp.removeEventFilter(instance)


def _unlock(qtbot, controller) -> MainWindow:
    controller.start()
    unlock = controller.unlock_dialog
    unlock.password.setText(PASSWORD)
    unlock.submit.click()
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)
    return controller.window


def test_changing_the_language_rebuilds_the_window_and_keeps_the_session(
    controller, qtbot, monkeypatch
):
    window = _unlock(qtbot, controller)
    session = controller.session
    _answer(monkeypatch, ("system", "blue", "pt_BR"))

    window.show_preferences()
    qtbot.waitUntil(lambda: controller.window is not window, timeout=5000)

    assert controller.session is session
    assert not session.is_locked
    assert controller.window.isVisible()
    assert controller.window._session is session
    assert QApplication.translate("MainWindow", "File") == "Arquivo"


def test_changing_only_the_color_does_not_rebuild_the_window(
    controller, qtbot, monkeypatch, settings
):
    Preferences(settings).store("system", "blue", "en")
    window = _unlock(qtbot, controller)
    _answer(monkeypatch, ("system", "red", "en"))

    window.show_preferences()
    qtbot.wait(50)

    assert controller.window is window
    assert theme.scheme_name() == "red"


def test_stored_preferences_come_back_with_a_new_controller(
    controller, qtbot, monkeypatch, settings, kdf
):
    window = _unlock(qtbot, controller)
    _answer(monkeypatch, ("dark", "green", "es"))
    window.show_preferences()
    qtbot.wait(50)

    reopened = AppController(controller._app, settings, kdf)
    try:
        assert reopened.preferences.mode() == "dark"
        assert reopened.preferences.color() == "green"
        assert reopened.preferences.language() == "es"
    finally:
        reopened._release()
        controller._app.removeEventFilter(reopened)
