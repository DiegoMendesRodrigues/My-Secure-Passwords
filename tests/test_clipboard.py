"""Tests of the self-clearing clipboard."""

import pytest
from PySide6.QtGui import QGuiApplication

from my_secure_passwords.utils.clipboard import (
    CLEAR_TIMEOUT_MS,
    SecretClipboard,
)


@pytest.fixture
def clipboard(qapp):
    """Yield the clipboard, emptied before and after.

    Only the offscreen platform is used, so that running the tests never
    touches the clipboard of the developer.
    """
    if qapp.platformName() != "offscreen":
        pytest.skip("needs QT_QPA_PLATFORM=offscreen")
    board = QGuiApplication.clipboard()
    board.clear()
    yield board
    board.clear()


def test_timeout_is_thirty_seconds():
    assert CLEAR_TIMEOUT_MS == 30_000


def test_secret_is_cleared_after_the_timeout(clipboard, qtbot):
    secrets = SecretClipboard(timeout_ms=50)
    secrets.copy("s3cret")
    assert clipboard.text() == "s3cret"
    qtbot.waitUntil(lambda: clipboard.text() == "", timeout=2000)
    assert not secrets.is_pending


def test_content_copied_later_is_kept(clipboard):
    secrets = SecretClipboard()
    secrets.copy("s3cret")
    clipboard.setText("something else")
    secrets.clear()
    assert clipboard.text() == "something else"


def test_clear_on_request(clipboard):
    secrets = SecretClipboard()
    secrets.copy("s3cret")
    secrets.clear()
    assert clipboard.text() == ""


def test_empty_text_is_not_copied(clipboard):
    clipboard.setText("kept")
    secrets = SecretClipboard()
    secrets.copy("")
    assert clipboard.text() == "kept"
    assert not secrets.is_pending


def test_privacy_formats_are_set(clipboard):
    SecretClipboard().copy("s3cret")
    formats = " ".join(clipboard.mimeData().formats())
    for name in (
        "ExcludeClipboardContentFromMonitorProcessing",
        "CanIncludeInClipboardHistory",
        "CanUploadToCloudClipboard",
        "x-kde-passwordManagerHint",
    ):
        assert name in formats
