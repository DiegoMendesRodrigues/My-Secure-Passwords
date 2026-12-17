"""Application entry point."""

import ctypes
import sys

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.capture_guard import guard as capture_guard
from my_secure_passwords.ui.components.button_pulse import (
    install_button_pulse,
)
from my_secure_passwords.ui.icons import app_icon
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.theme import apply_theme
from my_secure_passwords.utils import hardening


def _identify_on_windows() -> None:
    """Make the taskbar show our icon instead of the one of Python."""
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "DiegoMendesRodrigues.MySecurePasswords"
        )


def run(argv: list[str] | None = None) -> int:
    """Start the Qt event loop with the unlock screen.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Returns:
        The exit code returned by the Qt event loop.
    """
    _identify_on_windows()
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(APP_NAME)
    # Locking hides the main window before the unlock screen appears.
    app.setQuitOnLastWindowClosed(False)
    apply_theme(app)
    preferences = Preferences(QSettings())
    if preferences.protect():
        hardening.protect_process()
        capture_guard.install(app)
    preferences.apply(app)
    install_button_pulse(app)
    app.setWindowIcon(app_icon())
    controller = AppController(app)
    controller.start()
    return app.exec()


def main() -> int:
    """Console entry point used by ``python -m`` and the package script."""
    return run()


if __name__ == "__main__":
    sys.exit(main())
