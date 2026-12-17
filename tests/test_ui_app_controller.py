"""Tests of the controller that moves between unlock screen and vault."""

import functools
from pathlib import Path

import pytest
from PySide6.QtCore import QEvent, QRect, QSettings, Qt
from PySide6.QtGui import QAction, QGuiApplication
from PySide6.QtWidgets import QApplication, QDialog, QMenu
from shiboken6 import isValid

from my_secure_passwords.core.session import LOCK_TIMEOUT_SECONDS, Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import app_controller
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog

PASSWORD = "correct horse battery"
LAST_VAULT_KEY = "vault/last_path"


class FakeClock:
    """A clock that moves only when a test advances it."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch) -> FakeClock:
    """Make every session created by the controller use the fake clock."""
    fake = FakeClock()
    monkeypatch.setattr(
        app_controller,
        "Session",
        functools.partial(Session, clock=fake, wall_clock=fake),
    )
    return fake


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    """Return the default vault path, which is inside the temporary folder."""
    return tmp_path / "Documents" / "My Secure Passwords" / "vault.msp"


@pytest.fixture(autouse=True)
def default_path(monkeypatch, vault_path):
    """Keep the real Documents folder out of the tests."""
    monkeypatch.setattr(
        app_controller, "default_vault_path", lambda: vault_path
    )


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture
def quits(monkeypatch, qapp) -> list:
    """Record the requests to quit the application."""
    calls = []
    monkeypatch.setattr(
        QApplication, "quit", lambda *args, **kwargs: calls.append(1)
    )
    return calls


@pytest.fixture
def controller(qapp, settings, kdf, clock, quits):
    """Yield a controller that is released after the test."""
    instance = AppController(qapp, settings, kdf)
    yield instance
    instance._release()
    if instance.window is not None:
        instance.window.close()
        instance.window = None
    if instance.unlock_dialog is not None:
        instance.unlock_dialog.close()
    qapp.removeEventFilter(instance)


@pytest.fixture
def board(qapp):
    """Yield the clipboard, only on the offscreen platform (in memory)."""
    if qapp.platformName() != "offscreen":
        pytest.skip("needs QT_QPA_PLATFORM=offscreen")
    clipboard = QGuiApplication.clipboard()
    clipboard.clear()
    yield clipboard
    clipboard.clear()


@pytest.fixture
def wiped(monkeypatch):
    """Record what the windows show at the moment they are wiped."""
    seen = []
    original = MainWindow.wipe

    def spy(self):
        original(self)
        seen.append(
            (
                self.category_tree.topLevelItemCount(),
                self.credential_list.topLevelItemCount(),
            )
        )

    monkeypatch.setattr(MainWindow, "wipe", spy)
    return seen


def _create_vault_file(path: Path, kdf) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()


def _type_and_submit(dialog: UnlockDialog, password: str) -> None:
    dialog.password.setText(password)
    if dialog.creating:
        dialog.repeat.setText(password)
    dialog.submit.click()


def _unlock(controller: AppController, qtbot) -> None:
    """Start the controller and unlock the vault with the right password."""
    controller.start()
    _type_and_submit(controller.unlock_dialog, PASSWORD)
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)


def _wait_until_locked(controller, qtbot) -> None:
    qtbot.waitUntil(lambda: controller.window is None, timeout=5000)


# Start and unlock


def test_start_without_a_vault_offers_to_create_one(controller, vault_path):
    controller.start()
    dialog = controller.unlock_dialog
    assert dialog.path == vault_path
    assert dialog.creating
    assert controller.window is None


def test_start_remembers_the_last_vault_file(
    controller, settings, kdf, tmp_path
):
    other = tmp_path / "elsewhere" / "other.msp"
    _create_vault_file(other, kdf)
    settings.setValue(LAST_VAULT_KEY, str(other))
    controller.start()
    assert controller.unlock_dialog.path == other
    assert not controller.unlock_dialog.creating


def test_missing_last_vault_file_falls_back_to_the_default(
    controller, settings, tmp_path, vault_path
):
    settings.setValue(LAST_VAULT_KEY, str(tmp_path / "gone.msp"))
    controller.start()
    assert controller.unlock_dialog.path == vault_path


def test_creating_a_vault_opens_the_window(controller, qtbot, vault_path):
    controller.start()
    _type_and_submit(controller.unlock_dialog, PASSWORD)
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)
    assert controller.window.isVisible()
    assert controller.session is not None
    assert not controller.session.is_locked
    assert vault_path.is_file()


def test_opened_vault_is_remembered(controller, qtbot, settings, vault_path):
    _unlock(controller, qtbot)
    assert settings.value(LAST_VAULT_KEY) == str(vault_path)


def test_wrong_password_keeps_the_vault_locked(
    controller, qtbot, kdf, vault_path
):
    _create_vault_file(vault_path, kdf)
    controller.start()
    _type_and_submit(controller.unlock_dialog, "wrong password")
    assert controller.window is None
    assert controller.session is None
    assert controller.unlock_dialog.error.text()


def test_correct_password_opens_the_existing_vault(
    controller, qtbot, kdf, vault_path
):
    _create_vault_file(vault_path, kdf)
    controller.start()
    _type_and_submit(controller.unlock_dialog, PASSWORD)
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)
    assert controller.session is not None


def test_closing_the_unlock_screen_quits(controller, quits):
    controller.start()
    controller.unlock_dialog.reject()
    assert quits == [1]


# Manual lock


def test_lock_action_returns_to_the_unlock_screen(controller, qtbot, wiped):
    _unlock(controller, qtbot)
    window = controller.window
    lock = next(
        action
        for action in window.findChildren(QAction)
        if action.text() == "Lock"
    )
    lock.trigger()
    _wait_until_locked(controller, qtbot)
    assert controller.unlock_dialog.isVisible()
    assert controller.session is None


def test_lock_empties_the_trees_of_the_window(controller, qtbot, wiped):
    _unlock(controller, qtbot)
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    assert wiped == [(0, 0)]


def test_lock_hides_the_window(controller, qtbot):
    _unlock(controller, qtbot)
    window = controller.window
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    assert not isValid(window) or not window.isVisible()


def test_lock_closes_open_dialogs(controller, qtbot):
    _unlock(controller, qtbot)
    dialog = QDialog()
    dialog.show()
    menu = QMenu()
    menu.show()
    qtbot.addWidget(dialog)
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    assert not dialog.isVisible()
    assert not menu.isVisible()


def test_lock_clears_the_clipboard(controller, qtbot, board):
    _unlock(controller, qtbot)
    controller.clipboard.copy("s3cret")
    assert board.text() == "s3cret"
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    assert board.text() == ""


def test_lock_releases_the_repository(controller, qtbot):
    _unlock(controller, qtbot)
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    assert controller._repository is None


def test_unlock_again_after_a_lock(controller, qtbot):
    _unlock(controller, qtbot)
    controller.session.lock()
    _wait_until_locked(controller, qtbot)
    _type_and_submit(controller.unlock_dialog, PASSWORD)
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)
    assert not controller.session.is_locked


# Automatic lock


def test_inactivity_locks_after_the_timeout(controller, qtbot, clock):
    _unlock(controller, qtbot)
    clock.advance(LOCK_TIMEOUT_SECONDS + 1)
    _wait_until_locked(controller, qtbot)
    assert controller.unlock_dialog.isVisible()


def test_vault_stays_open_before_the_timeout(controller, qtbot, clock):
    _unlock(controller, qtbot)
    clock.advance(LOCK_TIMEOUT_SECONDS - 1)
    assert controller.session.check() is False
    assert controller.window is not None


def test_activity_restarts_the_inactivity_period(controller, qtbot, clock):
    _unlock(controller, qtbot)
    clock.advance(LOCK_TIMEOUT_SECONDS - 10)
    qtbot.keyClick(controller.window, Qt.Key.Key_A)
    clock.advance(LOCK_TIMEOUT_SECONDS - 10)
    assert controller.session.check() is False
    assert controller.window is not None
    clock.advance(11)
    _wait_until_locked(controller, qtbot)


def test_input_after_the_deadline_does_not_revive_the_vault(
    controller, qtbot, clock
):
    _unlock(controller, qtbot)
    clock.advance(LOCK_TIMEOUT_SECONDS + 1)
    qtbot.keyClick(controller.window, Qt.Key.Key_A)
    _wait_until_locked(controller, qtbot)
    assert controller.session is None


def test_input_without_an_open_vault_is_ignored(controller, qapp):
    event = QEvent(QEvent.Type.KeyPress)
    assert controller.eventFilter(qapp, event) is False
    assert controller.session is None


# Closing the window


def test_closing_the_window_quits_and_forgets_the_vault(
    controller, qtbot, quits
):
    _unlock(controller, qtbot)
    controller.window.close()
    assert quits == [1]
    assert controller.window is None
    assert controller.session is None
    assert controller._repository is None


def test_closing_the_window_does_not_show_the_unlock_screen(controller, qtbot):
    _unlock(controller, qtbot)
    controller.window.close()
    assert controller.window is None
    assert not controller.unlock_dialog.isVisible()


# Window size


@pytest.fixture
def shown_maximized(monkeypatch) -> list[MainWindow]:
    """Record the windows that are shown maximized."""
    calls: list[MainWindow] = []
    original = MainWindow.showMaximized

    def spy(self, *args, **kwargs):
        calls.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(MainWindow, "showMaximized", spy)
    return calls


def test_the_window_opens_maximized(controller, qtbot, shown_maximized):
    _unlock(controller, qtbot)
    assert shown_maximized == [controller.window]


def test_rebuilding_a_maximized_window_keeps_it_maximized(
    controller, qtbot, shown_maximized
):
    _unlock(controller, qtbot)
    old = controller.window
    controller._rebuild_window()
    assert controller.window is not old
    assert shown_maximized == [old, controller.window]


def test_rebuilding_a_normal_window_keeps_it_normal(
    controller, qtbot, shown_maximized
):
    _unlock(controller, qtbot)
    old = controller.window
    old.showNormal()
    geometry = QRect(100, 120, 700, 500)
    old.setGeometry(geometry)
    controller._rebuild_window()
    assert controller.window is not old
    assert shown_maximized == [old]
    assert not controller.window.isMaximized()
    assert controller.window.geometry() == geometry
