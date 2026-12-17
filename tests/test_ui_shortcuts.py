"""Tests of the keyboard shortcuts: defaults, storage, editing and use."""

import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtGui import QKeySequence
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialogButtonBox, QMenu

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Category, Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.shortcuts import DEFAULTS, Shortcuts, shortcuts
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.help_dialogs import ShortcutsDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"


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


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture(autouse=True)
def bound(settings):
    """Keep the shortcuts of the application in the temporary settings."""
    shortcuts.bind(settings)
    yield settings
    shortcuts.bind(None)


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def make_window(qtbot, service):
    """Return a factory of shown and active windows over one vault."""
    created = []

    def build() -> MainWindow:
        window = MainWindow(
            Session(service), SecretClipboard(clipboard=_FakeBoard())
        )
        qtbot.addWidget(window)
        window.show()
        qtbot.waitExposed(window)
        window.activateWindow()
        # Shortcuts only reach an active window, which takes an event loop.
        qtbot.waitUntil(window.isActiveWindow, timeout=2000)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


def _show(qtbot, dialog):
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    dialog.activateWindow()
    qtbot.waitUntil(dialog.isActiveWindow, timeout=2000)
    return dialog


def _button(dialog, standard) -> object:
    return dialog.findChild(QDialogButtonBox).button(standard)


def _set_key(dialog: ShortcutsDialog, name: str, keys: str) -> None:
    dialog.editors[name].setKeySequence(QKeySequence(keys))


# Shortcuts: defaults and storage


def test_defaults_are_used_when_nothing_is_stored(settings):
    store = Shortcuts()
    store.bind(settings)

    assert store.all() == DEFAULTS
    assert store.key("lock") == "Ctrl+L"
    assert store.key("file_menu") == "Alt+A"
    assert store.key("help_menu") == "Alt+H"


def test_a_customized_shortcut_is_stored_and_read_back(tmp_path, settings):
    store = Shortcuts()
    store.bind(settings)
    store.save({"lock": "Ctrl+J"})
    settings.sync()

    reopened = Shortcuts()
    reopened.bind(
        QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    )
    assert reopened.key("lock") == "Ctrl+J"
    assert reopened.key("new_credential") == DEFAULTS["new_credential"]


def test_a_default_shortcut_is_not_written_to_the_settings(settings):
    store = Shortcuts()
    store.bind(settings)
    store.save({"lock": "Ctrl+J", "search": DEFAULTS["search"]})
    store.save(dict(DEFAULTS))

    assert not settings.contains("shortcuts/lock")
    assert not settings.contains("shortcuts/search")


def test_saving_emits_changed(settings):
    store = Shortcuts()
    store.bind(settings)
    announced = []
    store.changed.connect(lambda: announced.append(True))

    store.save({"lock": "Ctrl+J"})

    assert announced == [True]


def test_an_empty_stored_value_means_the_default(settings):
    settings.setValue("shortcuts/lock", "")
    store = Shortcuts()
    store.bind(settings)

    assert store.key("lock") == DEFAULTS["lock"]


def test_tab_is_not_configurable(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())
    last = dialog.table.rowCount() - 1

    assert dialog.table.cellWidget(last, 1) is None
    assert dialog.table.item(last, 1).text() == "Tab"
    assert "switch_lists" not in dialog.editors


# ShortcutsDialog: editing


def test_the_dialog_edits_every_shortcut(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())

    assert dialog.keys() == DEFAULTS
    _set_key(dialog, "lock", "Ctrl+J")
    assert dialog.keys()["lock"] == "Ctrl+J"


def test_saving_the_dialog_stores_the_edited_shortcut(qtbot, bound):
    dialog = _show(qtbot, ShortcutsDialog())
    outcomes = []
    dialog.accepted.connect(lambda: outcomes.append("accepted"))
    _set_key(dialog, "lock", "Ctrl+J")

    _button(dialog, QDialogButtonBox.StandardButton.Save).click()

    assert outcomes == ["accepted"]
    assert shortcuts.key("lock") == "Ctrl+J"
    assert bound.value("shortcuts/lock") == "Ctrl+J"


def test_a_duplicate_shortcut_is_refused(qtbot, bound):
    dialog = _show(qtbot, ShortcutsDialog())
    outcomes = []
    dialog.accepted.connect(lambda: outcomes.append("accepted"))
    _set_key(dialog, "lock", DEFAULTS["new_credential"])

    _button(dialog, QDialogButtonBox.StandardButton.Save).click()

    assert outcomes == []
    assert dialog.error.text() == "Two actions cannot use the same shortcut."
    assert shortcuts.key("lock") == DEFAULTS["lock"]
    assert not bound.contains("shortcuts/lock")


def test_an_empty_shortcut_is_refused(qtbot, bound):
    dialog = _show(qtbot, ShortcutsDialog())
    outcomes = []
    dialog.accepted.connect(lambda: outcomes.append("accepted"))
    _set_key(dialog, "lock", "")

    _button(dialog, QDialogButtonBox.StandardButton.Save).click()

    assert outcomes == []
    assert dialog.error.text() == "Every action needs a shortcut."
    assert not bound.contains("shortcuts/lock")


def test_restore_defaults_puts_back_every_default(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())
    _set_key(dialog, "lock", "Ctrl+J")
    _set_key(dialog, "search", "")
    dialog.error.setText("old message")

    _button(dialog, QDialogButtonBox.StandardButton.RestoreDefaults).click()

    assert dialog.keys() == DEFAULTS
    assert dialog.error.text() == ""


def test_restore_defaults_does_not_store_anything_before_saving(qtbot, bound):
    dialog = _show(qtbot, ShortcutsDialog())
    _set_key(dialog, "lock", "Ctrl+J")

    _button(dialog, QDialogButtonBox.StandardButton.RestoreDefaults).click()

    assert not bound.contains("shortcuts/lock")


def test_cancel_keeps_the_shortcuts_as_they_were(qtbot, bound):
    dialog = _show(qtbot, ShortcutsDialog())
    _set_key(dialog, "lock", "Ctrl+J")

    _button(dialog, QDialogButtonBox.StandardButton.Cancel).click()

    assert shortcuts.key("lock") == DEFAULTS["lock"]
    assert not bound.contains("shortcuts/lock")


def test_saved_shortcut_reaches_the_main_window(qtbot, make_window, bound):
    window = make_window()
    dialog = _show(qtbot, ShortcutsDialog())
    _set_key(dialog, "lock", "Ctrl+J")

    _button(dialog, QDialogButtonBox.StandardButton.Save).click()

    assert window.lock_action.shortcut().toString() == "Ctrl+J"


def test_new_shortcut_works_and_the_old_one_stops(qtbot, make_window):
    window = make_window()
    dialog = _show(qtbot, ShortcutsDialog())
    _set_key(dialog, "lock", "Ctrl+J")
    _button(dialog, QDialogButtonBox.StandardButton.Save).click()
    session = window._session
    # Closing the dialog gives the focus back, so the window takes it again.
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow, timeout=2000)

    QTest.keySequence(window, QKeySequence("Ctrl+L"))
    assert not session.is_locked

    QTest.keySequence(window, QKeySequence("Ctrl+J"))
    assert session.is_locked


# Menu keys


def _menu_is_opened(qtbot, window, keys: str, menu_name: str) -> QMenu:
    menu = getattr(window, menu_name)
    QTest.keySequence(window, QKeySequence(keys))
    try:
        qtbot.waitUntil(menu.isVisible, timeout=2000)
    finally:
        menu.hide()
    return menu


def test_alt_a_opens_the_file_menu(qtbot, make_window):
    window = make_window()

    menu = _menu_is_opened(qtbot, window, "Alt+A", "file_menu")

    assert menu is window.file_menu


def test_alt_h_opens_the_help_menu(qtbot, make_window):
    window = make_window()

    menu = _menu_is_opened(qtbot, window, "Alt+H", "help_menu")

    assert menu is window.help_menu


# Dialogs of the credentials and categories


@pytest.fixture
def credential(qtbot):
    category_id = uuid.uuid4()
    return category_id, Credential(
        uuid.uuid4(),
        category_id,
        "Mail",
        ICON_NAMES[0],
        username="ana",
        password="x",
    )


def test_credential_dialog_uses_the_saved_save_and_cancel_keys(
    qtbot, credential, bound
):
    category_id, item = credential
    shortcuts.save({"save": "Ctrl+E", "cancel": "Ctrl+Q"})
    dialog = _show(qtbot, CredentialDialog(item, [(category_id, "Bank")]))

    assert _button(
        dialog, QDialogButtonBox.StandardButton.Save
    ).shortcut() == (QKeySequence("Ctrl+E"))
    assert _button(
        dialog, QDialogButtonBox.StandardButton.Cancel
    ).shortcut() == QKeySequence("Ctrl+Q")


def test_category_dialog_uses_the_saved_save_and_cancel_keys(qtbot, bound):
    shortcuts.save({"save": "Ctrl+E", "cancel": "Ctrl+Q"})
    category = Category(uuid.uuid4(), "Travel", ICON_NAMES[0])
    dialog = _show(qtbot, CategoryDialog(category, [], False))

    assert _button(
        dialog, QDialogButtonBox.StandardButton.Save
    ).shortcut() == (QKeySequence("Ctrl+E"))
    assert _button(
        dialog, QDialogButtonBox.StandardButton.Cancel
    ).shortcut() == QKeySequence("Ctrl+Q")


def test_dialogs_keep_the_default_keys_without_a_change(qtbot, credential):
    category_id, item = credential
    dialog = _show(qtbot, CredentialDialog(item, [(category_id, "Bank")]))

    assert _button(
        dialog, QDialogButtonBox.StandardButton.Save
    ).shortcut() == (QKeySequence("Ctrl+S"))
