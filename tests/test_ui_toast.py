"""Tests of the message shown after copying to the clipboard."""

import uuid

from PySide6.QtCore import QPoint
from PySide6.QtWidgets import QWidget

from my_secure_passwords.models.entities import Credential
from my_secure_passwords.ui.components import toast as toast_module
from my_secure_passwords.ui.components.toast import (
    DURATION_MS,
    Toast,
    show_toast,
)
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog


class FakeClipboard:
    """Keep the copied text in memory."""

    def __init__(self):
        self.text = None

    def copy(self, text):
        self.text = text


def test_message_stays_one_second_and_hides(qtbot):
    """The timer is set to one second and hides the message."""
    window = QWidget()
    qtbot.addWidget(window)
    window.show()

    toast = show_toast(window, "Copied")

    assert DURATION_MS == 1000
    assert toast.isVisible()
    assert toast.timer.interval() == DURATION_MS
    assert toast.timer.isActive()
    toast.timer.timeout.emit()
    assert not toast.isVisible()


def test_message_is_reused_and_restarts_its_time(qtbot):
    """A second copy does not stack another message."""
    window = QWidget()
    qtbot.addWidget(window)
    window.show()
    first = show_toast(window, "one")
    first.timer.stop()

    second = show_toast(window, "two")

    assert second is first
    assert first.text() == "two"
    assert first.timer.isActive()


def test_both_copy_buttons_show_the_message(qtbot):
    """The user name and password buttons confirm the copy."""
    category = uuid.uuid4()
    clipboard = FakeClipboard()
    dialog = CredentialDialog(
        Credential(uuid.uuid4(), category, "n", "key", username="u"),
        [(category, "c")],
        clipboard=clipboard,
    )
    dialog.password.setText("secret")
    qtbot.addWidget(dialog)
    dialog.show()

    for button, expected in (
        (dialog.copy_username_button, "u"),
        (dialog.copy_password_button, "secret"),
    ):
        button.click()
        toast = dialog.findChild(Toast)

        assert clipboard.text == expected
        assert toast.isVisible()
        assert toast.text() == "Copied"
        toast.hide()


def test_message_appears_left_of_the_pointer(qtbot, monkeypatch):
    """It ends just before the pointer, vertically centered on it."""
    window = QWidget()
    window.resize(400, 300)
    qtbot.addWidget(window)
    window.show()
    pointer = window.mapToGlobal(QPoint(250, 150))
    monkeypatch.setattr(toast_module.QCursor, "pos", lambda: pointer)

    toast = show_toast(window, "Copied")

    assert toast.x() + toast.width() == 250 - toast_module.GAP
    assert abs(toast.y() + toast.height() // 2 - 150) <= 1


def test_message_stays_inside_the_window(qtbot, monkeypatch):
    """Near the left edge it is not cut off."""
    window = QWidget()
    window.resize(400, 300)
    qtbot.addWidget(window)
    window.show()
    pointer = window.mapToGlobal(QPoint(3, 1))
    monkeypatch.setattr(toast_module.QCursor, "pos", lambda: pointer)

    toast = show_toast(window, "Copied")

    assert (toast.x(), toast.y()) == (0, 0)
