"""Tests of the application entry point."""

from pathlib import Path

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from my_secure_passwords import main as entry
from my_secure_passwords.config import APP_NAME
from my_secure_passwords.ui import app_controller
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.components.button_pulse import (
    ButtonPulse,
    PulseEffect,
)
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.theme import set_scheme


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "Documents" / "My Secure Passwords" / "vault.msp"


@pytest.fixture
def isolated_start(monkeypatch, tmp_path, vault_path):
    """Keep the registry and the Documents folder away from the tests.

    The event loop is replaced, so ``run`` returns once the unlock screen
    is shown. The preferences are stored in a file of the test and are
    English, so the translators do not depend on the language of the
    machine.
    """
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    Preferences(settings).store("system", "blue", "en")
    monkeypatch.setattr(entry, "QSettings", lambda *a, **k: settings)
    monkeypatch.setattr(app_controller, "QSettings", lambda *a, **k: settings)
    monkeypatch.setattr(
        app_controller, "default_vault_path", lambda: vault_path
    )
    monkeypatch.setattr(QApplication, "exec", lambda *args, **kwargs: 7)
    return settings


@pytest.fixture
def application(qapp):
    """Restore the application settings and filters changed by ``run``.

    The button pulse filter stays on the shared application otherwise.
    """
    yield qapp
    qapp.setQuitOnLastWindowClosed(True)
    qapp.setStyleSheet("")
    set_scheme("blue")
    qapp.styleHints().setColorScheme(Qt.ColorScheme.Unknown)
    install_translators(qapp, "en")
    for watcher in qapp.findChildren(ButtonPulse):
        qapp.removeEventFilter(watcher)
        watcher.deleteLater()


def _controllers(app) -> list[AppController]:
    return app.findChildren(AppController)


def _release_controllers(app) -> None:
    for controller in _controllers(app):
        controller._release()
        if controller.unlock_dialog is not None:
            controller.unlock_dialog.close()
        app.removeEventFilter(controller)


def test_run_returns_the_exit_code_of_the_event_loop(
    application, isolated_start
):
    try:
        assert entry.run(["my-secure-passwords"]) == 7
    finally:
        _release_controllers(application)


def test_run_shows_the_unlock_screen(application, isolated_start):
    try:
        entry.run(["my-secure-passwords"])
        # The newest controller is the last child; earlier ones were released.
        dialog = _controllers(application)[-1].unlock_dialog
        assert dialog is not None
        assert dialog.creating
        assert dialog.isVisible()
    finally:
        _release_controllers(application)


def test_run_sets_the_application_name(application, isolated_start):
    try:
        entry.run(["my-secure-passwords"])
        assert application.applicationName() == APP_NAME
        assert application.organizationName() == APP_NAME
    finally:
        _release_controllers(application)


def test_run_keeps_the_application_alive_when_windows_close(
    application, isolated_start
):
    try:
        entry.run(["my-secure-passwords"])
        assert application.quitOnLastWindowClosed() is False
    finally:
        _release_controllers(application)


def test_run_applies_the_theme(application, isolated_start):
    try:
        entry.run(["my-secure-passwords"])
        assert application.styleSheet().strip()
    finally:
        _release_controllers(application)


def test_run_pulses_the_buttons_of_the_application(
    application, isolated_start, qtbot
):
    try:
        entry.run(["my-secure-passwords"])
        button = QPushButton("Test")
        qtbot.addWidget(button)
        button.show()
        qtbot.waitExposed(button)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        assert isinstance(button.graphicsEffect(), PulseEffect)
    finally:
        _release_controllers(application)


def test_main_returns_the_result_of_run(monkeypatch):
    monkeypatch.setattr(entry, "run", lambda: 3)
    assert entry.main() == 3
