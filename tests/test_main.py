"""Tests for the application entry point and main window."""

from PySide6.QtWidgets import QMainWindow

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.main import create_main_window


def test_main_window_is_qmainwindow(qtbot):
    """The factory returns a QMainWindow instance."""
    window = create_main_window()
    qtbot.addWidget(window)

    assert isinstance(window, QMainWindow)


def test_main_window_title(qtbot):
    """The window title is the application name."""
    window = create_main_window()
    qtbot.addWidget(window)

    assert window.windowTitle() == APP_NAME == "My Secure Passwords"


def test_main_window_shows(qtbot):
    """The window can be shown and becomes visible."""
    window = create_main_window()
    qtbot.addWidget(window)

    window.show()
    qtbot.waitExposed(window)

    assert window.isVisible()
