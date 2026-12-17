"""Tests of Auto-Type in the window, the capture guard and its preference."""

from pathlib import Path

import pytest
from PySide6.QtCore import QEvent, QObject, QSettings, Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import QDialog, QWidget

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import capture_guard as guard_module
from my_secure_passwords.ui import preferences as preferences_module
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.shortcuts import DEFAULTS
from my_secure_passwords.ui.theme import DEFAULT_SCHEME, set_scheme
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.preferences_dialog import PreferencesDialog
from my_secure_passwords.utils import autotype
from my_secure_passwords.utils.autotype import AutoTypeError
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
USER = "ana"
SECRET = "s3cret-value"

WAYLAND_TEXT = (
    "Auto-Type does not work on Wayland, which does not let a program type "
    "into another one. Log in to an X11 session to use it."
)
XDOTOOL_TEXT = (
    "Auto-Type needs the xdotool program. Install it with the package "
    "manager of your system."
)
GENERIC_TEXT = "Auto-Type is not available on this system."
UNTYPED_TEXT = "The user name and the password could not be typed."
REASON_TEXTS = [
    ("wayland", WAYLAND_TEXT),
    ("no-xdotool", XDOTOOL_TEXT),
    ("no-display", GENERIC_TEXT),
    ("unsupported", GENERIC_TEXT),
]


class _FakeBoard:
    """Stand-in for the system clipboard, which is never touched."""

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


class _Recorder:
    """Record calls to a replaced function."""

    def __init__(self, result=None) -> None:
        self.result = result
        self.calls: list[tuple] = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result


class _FakeTimer:
    """Stand-in for QTimer that keeps the single shots instead of waiting."""

    scheduled: list[tuple[int, object]] = []

    @staticmethod
    def singleShot(milliseconds, callback) -> None:
        _FakeTimer.scheduled.append((milliseconds, callback))


@pytest.fixture
def restore_appearance(qapp):
    """Put back the theme, the Qt color scheme and the translators."""
    yield
    set_scheme(DEFAULT_SCHEME)
    qapp.styleHints().setColorScheme(Qt.ColorScheme.Unknown)
    install_translators(qapp, "en")


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def window(qtbot, service):
    main = MainWindow(
        Session(service), SecretClipboard(clipboard=_FakeBoard())
    )
    qtbot.addWidget(main)
    main.show()
    qtbot.waitExposed(main)
    yield main
    main.wipe()


@pytest.fixture
def preferred_window(qtbot, service, settings):
    main = MainWindow(
        Session(service),
        SecretClipboard(clipboard=_FakeBoard()),
        preferences=Preferences(settings),
    )
    qtbot.addWidget(main)
    yield main
    main.wipe()


@pytest.fixture
def capture_spy(monkeypatch):
    """Record the calls to the Windows capture call instead of making them."""
    spy = _Recorder(result=True)
    monkeypatch.setattr(guard_module, "set_capture_protection", spy)
    return spy


@pytest.fixture
def messages(monkeypatch):
    """Record the message boxes and answer questions with ``answer``."""
    recorded = {
        "warning": [],
        "question": [],
        "answer": main_window.QMessageBox.StandardButton.Yes,
    }

    class RecordingBox(main_window.QMessageBox):
        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return main_window.QMessageBox.StandardButton.Ok

        @staticmethod
        def question(parent, title, text, *args, **kwargs):
            recorded["question"].append(text)
            return recorded["answer"]

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def typed(monkeypatch):
    """Record what Auto-Type would type, instead of typing it."""
    calls = []
    monkeypatch.setattr(
        autotype,
        "type_credential",
        lambda username, password, backend=None: calls.append(
            (username, password)
        ),
    )
    return calls


@pytest.fixture
def timers(monkeypatch):
    """Keep the Auto-Type single shots until the test runs them."""
    _FakeTimer.scheduled = []
    monkeypatch.setattr(main_window, "QTimer", _FakeTimer)
    return _FakeTimer.scheduled


def _credential(service, url="https://mail.example.com"):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(
        category.id,
        "Mail",
        ICON_NAMES[0],
        description="Work",
        url=url,
        username=USER,
        password=SECRET,
    )


def _credential_selected(window, service) -> None:
    """Add the credential to the vault and select it in the window."""
    _credential(service)
    window.reload()
    _select_first_credential(window)


def _select_first_credential(window) -> None:
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )


def _autotype_item(menu):
    return next(a for a in menu.actions() if a.text() == "Auto-Type")


def _answer_preferences(monkeypatch, protect: bool) -> None:
    def fake_exec(self, *args, **kwargs):
        self.protect.setChecked(protect)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(PreferencesDialog, "exec", fake_exec)


# Capture guard


def test_install_watches_the_application_only_once():
    class FakeApp:
        def __init__(self) -> None:
            self.filters: list[object] = []

        def installEventFilter(self, watcher) -> None:
            self.filters.append(watcher)

    guard = guard_module.CaptureGuard()
    app = FakeApp()

    guard.install(app)
    guard.install(app)

    assert app.filters == [guard]


def test_set_enabled_before_install_marks_nothing(qtbot, capture_spy):
    window = QWidget()
    qtbot.addWidget(window)
    window.show()
    guard = guard_module.CaptureGuard()

    guard.set_enabled(True)

    assert guard.enabled is True
    assert capture_spy.calls == []


def test_set_enabled_marks_the_visible_windows_only(qtbot, qapp, capture_spy):
    guard = guard_module.CaptureGuard()
    guard.install(qapp)
    try:
        shown = QWidget()
        qtbot.addWidget(shown)
        shown.show()
        qtbot.waitExposed(shown)
        hidden = QWidget()
        qtbot.addWidget(hidden)
        capture_spy.calls.clear()

        guard.set_enabled(False)

        assert ((int(shown.winId()), False), {}) in capture_spy.calls
        assert ((int(hidden.winId()), False), {}) not in capture_spy.calls
    finally:
        qapp.removeEventFilter(guard)


def test_a_window_is_marked_when_it_appears(qtbot, qapp, capture_spy):
    guard = guard_module.CaptureGuard()
    guard.install(qapp)
    try:
        guard.set_enabled(True)
        window = QWidget()
        qtbot.addWidget(window)

        window.show()
        qtbot.waitExposed(window)

        assert ((int(window.winId()), True), {}) in capture_spy.calls
    finally:
        qapp.removeEventFilter(guard)


def test_event_filter_marks_a_window_on_show(qtbot, capture_spy):
    guard = guard_module.CaptureGuard()
    guard.set_enabled(True)
    window = QWidget()
    qtbot.addWidget(window)

    result = guard.eventFilter(window, QEvent(QEvent.Type.Show))

    assert result is False
    assert capture_spy.calls == [((int(window.winId()), True), {})]


def test_event_filter_does_not_mark_child_widgets(qtbot, capture_spy):
    guard = guard_module.CaptureGuard()
    guard.set_enabled(True)
    parent = QWidget()
    qtbot.addWidget(parent)
    child = QWidget(parent)

    result = guard.eventFilter(child, QEvent(QEvent.Type.Show))

    assert result is False
    assert capture_spy.calls == []


def test_event_filter_ignores_objects_that_are_not_widgets(capture_spy):
    guard = guard_module.CaptureGuard()
    guard.set_enabled(True)

    result = guard.eventFilter(QObject(), QEvent(QEvent.Type.Show))

    assert result is False
    assert capture_spy.calls == []


def test_event_filter_ignores_other_events(qtbot, capture_spy):
    guard = guard_module.CaptureGuard()
    guard.set_enabled(True)
    window = QWidget()
    qtbot.addWidget(window)

    result = guard.eventFilter(window, QEvent(QEvent.Type.Hide))

    assert result is False
    assert capture_spy.calls == []


def test_the_module_guard_is_a_single_instance():
    assert isinstance(guard_module.guard, guard_module.CaptureGuard)


# The protection preference


def test_protection_is_on_by_default(settings):
    assert Preferences(settings).protect() is True


@pytest.mark.parametrize("stored", ["false", "0", False])
def test_protection_is_off_for_false_values(settings, stored):
    settings.setValue("security/protect", stored)

    assert Preferences(settings).protect() is False


def test_protection_choice_survives_a_restart(tmp_path):
    path = str(tmp_path / "settings.ini")
    first = QSettings(path, QSettings.Format.IniFormat)
    Preferences(first).set_protect(False)
    first.sync()

    reopened = QSettings(path, QSettings.Format.IniFormat)
    assert Preferences(reopened).protect() is False

    Preferences(reopened).set_protect(True)
    reopened.sync()
    again = QSettings(path, QSettings.Format.IniFormat)
    assert Preferences(again).protect() is True


@pytest.mark.parametrize("protect", [True, False])
def test_apply_passes_the_choice_to_the_capture_guard(
    qapp, settings, monkeypatch, restore_appearance, protect
):
    calls = _Recorder()
    monkeypatch.setattr(preferences_module.capture_guard, "set_enabled", calls)
    prefs = Preferences(settings)
    prefs.store("system", "blue", "en")
    prefs.set_protect(protect)

    prefs.apply(qapp)

    assert calls.calls == [((protect,), {})]


@pytest.mark.parametrize("protect", [True, False])
def test_dialog_checkbox_starts_with_the_saved_choice(
    qtbot, settings, protect
):
    prefs = Preferences(settings)
    prefs.set_protect(protect)
    dialog = PreferencesDialog(prefs)
    qtbot.addWidget(dialog)

    assert dialog.protect.isChecked() is protect


@pytest.mark.parametrize("checked", [True, False])
def test_show_preferences_saves_the_checkbox(
    preferred_window, settings, monkeypatch, checked
):
    Preferences(settings).set_protect(not checked)
    _answer_preferences(monkeypatch, checked)

    preferred_window.show_preferences()

    assert Preferences(settings).protect() is checked


# Auto-Type in the window


def test_autotype_has_the_ctrl_shift_t_shortcut(window):
    assert window.autotype_action.shortcut() == QKeySequence(
        DEFAULTS["autotype"]
    )
    assert DEFAULTS["autotype"] == "Ctrl+Shift+T"


def test_menu_enables_autotype_for_a_credential(window, service, monkeypatch):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))

    item = _autotype_item(window.credential_menu())

    assert item.isEnabled() is True


def test_menu_disables_autotype_without_a_credential(window, monkeypatch):
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    window.credential_list.setCurrentItem(None)

    item = _autotype_item(window.credential_menu())

    assert item.isEnabled() is False


@pytest.mark.parametrize(("reason", "text"), REASON_TEXTS)
def test_menu_disables_autotype_and_explains_why(
    window, service, monkeypatch, reason, text
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (False, reason))

    item = _autotype_item(window.credential_menu())

    assert item.isEnabled() is False
    assert item.toolTip() == text


def test_autotype_does_nothing_without_a_credential(
    window, messages, typed, monkeypatch
):
    window.credential_list.setCurrentItem(None)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    minimized = _Recorder()
    monkeypatch.setattr(window, "minimize_to_tray", minimized)

    window.autotype()

    assert messages["question"] == []
    assert messages["warning"] == []
    assert minimized.calls == []
    assert typed == []


@pytest.mark.parametrize(("reason", "text"), REASON_TEXTS)
def test_autotype_warns_when_unavailable(
    window, service, messages, typed, monkeypatch, reason, text
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (False, reason))
    minimized = _Recorder()
    monkeypatch.setattr(window, "minimize_to_tray", minimized)

    window.autotype()

    assert messages["warning"] == [text]
    assert messages["question"] == []
    assert minimized.calls == []
    assert typed == []


def test_refused_autotype_changes_nothing(
    window, service, messages, typed, timers, monkeypatch
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    messages["answer"] = main_window.QMessageBox.StandardButton.No
    minimized = _Recorder()
    monkeypatch.setattr(window, "minimize_to_tray", minimized)

    window.autotype()

    assert len(messages["question"]) == 1
    assert minimized.calls == []
    assert timers == []
    assert typed == []


def test_confirmed_autotype_minimizes_then_types_after_the_delay(
    window, service, messages, typed, timers, monkeypatch
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    minimized = _Recorder()
    monkeypatch.setattr(window, "minimize_to_tray", minimized)
    clipboard_copy = _Recorder()
    monkeypatch.setattr(window._clipboard, "copy", clipboard_copy)

    window.autotype()

    assert "after 6 seconds" in messages["question"][0]
    assert len(minimized.calls) == 1
    assert [milliseconds for milliseconds, _ in timers] == [6000]
    assert typed == []

    timers[0][1]()

    assert typed == [(USER, SECRET)]
    assert clipboard_copy.calls == []


def test_autotype_types_the_credential_of_the_request(
    window, service, messages, typed, timers, monkeypatch
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    monkeypatch.setattr(window, "minimize_to_tray", _Recorder())
    requested = window.current_credential()
    monkeypatch.setattr(window, "current_credential", lambda: requested)

    window.autotype()
    # The selection changes while the window switches; the typing keeps the
    # credential of the request.
    monkeypatch.setattr(window, "current_credential", lambda: None)
    timers[0][1]()

    assert typed == [(requested.username, requested.password)]


def test_locked_vault_types_nothing(
    window, service, messages, typed, timers, monkeypatch
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    monkeypatch.setattr(window, "minimize_to_tray", _Recorder())

    window.autotype()
    window.lock_action.trigger()
    timers[0][1]()

    assert typed == []


def test_a_failed_typing_restores_the_window_and_warns(
    window, service, messages, timers, monkeypatch
):
    _credential_selected(window, service)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))
    monkeypatch.setattr(window, "minimize_to_tray", _Recorder())
    restored = _Recorder()
    monkeypatch.setattr(window, "restore_from_tray", restored)

    def refused(username, password, backend=None):
        raise AutoTypeError("xdotool failed")

    monkeypatch.setattr(autotype, "type_credential", refused)

    window.autotype()
    timers[0][1]()

    assert len(restored.calls) == 1
    assert messages["warning"] == [UNTYPED_TEXT]
