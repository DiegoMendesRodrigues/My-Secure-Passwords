"""Application entry point.

Window creation is separated from the event loop so tests can build the
main window without starting the loop.
"""

import sys

from PySide6.QtWidgets import QApplication, QMainWindow

from my_secure_passwords.config import APP_NAME


def create_main_window() -> QMainWindow:
    """Create the main window without showing it.

    Requires a QApplication instance to exist.

    Returns:
        An empty QMainWindow titled with the application name.
    """
    window = QMainWindow()
    window.setWindowTitle(APP_NAME)
    window.resize(960, 600)
    return window


def run(argv: list[str] | None = None) -> int:
    """Start the Qt event loop and show the main window.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Returns:
        The exit code returned by the Qt event loop.
    """
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName(APP_NAME)
    window = create_main_window()
    window.show()
    return app.exec()


def main() -> int:
    """Console entry point used by ``python -m`` and the package script."""
    return run()


if __name__ == "__main__":
    sys.exit(main())
