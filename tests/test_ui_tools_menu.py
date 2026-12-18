"""Tests of the Tools menu, its Ctrl+T key and the discarded form widgets."""

import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtGui import QKeySequence
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QDialogButtonBox,
    QMessageBox,
    QWidget,
)
from shiboken6 import isValid

from my_secure_passwords.core import structures
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.shortcuts import DEFAULTS, shortcuts
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.help_dialogs import ShortcutsDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils import autotype
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
USER = "ana"
SECRET = "s3cret-value"
CATEGORY = uuid.UUID("6f1c2a3e-0d4b-4c1a-9e7f-2b3c4d5e6f70")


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


@pytest.fixture(autouse=True)
def bound(tmp_path: Path, qapp):
    """Keep the shortcuts in a temporary settings file, never the registry."""
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    shortcuts.bind(settings)
    yield settings
    shortcuts.bind(None)


@pytest.fixture
def install(qapp):
    """Install translators through the test, and remove them afterwards."""
    installed = []

    def run(language):
        translators = install_translators(qapp, language)
        installed.extend(translators)
        return translators

    yield run
    for translator in installed:
        qapp.removeTranslator(translator)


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


@pytest.fixture
def messages(monkeypatch):
    """Record the message boxes; questions are answered with No."""
    recorded = {"information": [], "warning": [], "question": []}

    class RecordingBox(QMessageBox):
        @staticmethod
        def information(parent, title, text, *args, **kwargs):
            recorded["information"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def question(parent, title, text, *args, **kwargs):
            recorded["question"].append(text)
            return QMessageBox.StandardButton.No

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


def _show(qtbot, dialog):
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    dialog.activateWindow()
    qtbot.waitUntil(dialog.isActiveWindow, timeout=2000)
    return dialog


def _button(dialog, standard):
    return dialog.findChild(QDialogButtonBox).button(standard)


def _menu_texts(menu) -> list[str]:
    return [
        "-" if action.isSeparator() else action.text()
        for action in menu.actions()
    ]


def _add_credential(service) -> None:
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(
        category.id,
        "Mail",
        ICON_NAMES[0],
        description="Work",
        url="https://mail.example.com",
        username=USER,
        password=SECRET,
    )


def _select_first_credential(window) -> None:
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )


def _credential_window(service, make_window):
    _add_credential(service)
    window = make_window()
    window.reload()
    _select_first_credential(window)
    return window


def _open_tools_by_key(qtbot, window, keys: str) -> None:
    """Send ``keys`` to the window and wait for the Tools menu to open."""
    QTest.keySequence(window, QKeySequence(keys))
    try:
        qtbot.waitUntil(window.tools_menu.isVisible, timeout=2000)
    finally:
        window.tools_menu.hide()


# Menu bar order and contents


def test_menu_bar_is_file_then_tools_then_help(make_window):
    window = make_window()
    bar = window.menuBar().actions()

    assert [action.text() for action in bar] == ["File", "Tools", "Help"]
    assert bar[0].menu() is window.file_menu
    assert bar[1].menu() is window.tools_menu
    assert bar[2].menu() is window.help_menu


def test_tools_menu_has_the_audit_and_the_leak_check_items(make_window):
    window = make_window()

    assert _menu_texts(window.tools_menu) == [
        "Security audit…",
        "-",
        "Leak check…",
        "Saved leak reports…",
        "-",
        "SSH agent",
        "Browser integration…",
    ]
    assert window.tools_menu.actions() == [
        window.audit_action,
        window.tools_menu.actions()[1],
        window.breach_action,
        window.breach_reports_action,
        window.tools_menu.actions()[4],
        window.ssh_agent_action,
        window.browser_action,
    ]


def test_tools_menu_has_a_separator_after_the_security_audit(make_window):
    window = make_window()
    actions = window.tools_menu.actions()

    assert actions[0] is window.audit_action
    assert actions[1].isSeparator()
    assert not actions[2].isSeparator()
    assert actions[2] is window.breach_action


def test_file_menu_does_not_have_the_security_audit_item(make_window):
    window = make_window()

    assert window.audit_action not in window.file_menu.actions()
    assert "Security audit…" not in _menu_texts(window.file_menu)


def test_file_menu_order_without_the_audit(make_window):
    window = make_window()

    assert _menu_texts(window.file_menu) == [
        "Import credentials…",
        "Export credentials…",
        "-",
        "Back up the vault…",
        "-",
        "Move the vault to the web service…",
        "-",
        "Trash…",
        "-",
        "Preferences…",
    ]


@pytest.mark.parametrize(
    ("language", "title"),
    [("en", "Tools"), ("pt_BR", "Ferramentas"), ("es", "Herramientas")],
)
def test_tools_menu_title_is_translated(make_window, install, language, title):
    install(language)
    window = make_window()

    assert window.menuBar().actions()[1].text() == title
    assert window.tools_menu.title() == title


# Ctrl+T opens the Tools menu


def test_tools_menu_shortcut_is_ctrl_t_by_default():
    assert DEFAULTS["tools_menu"] == "Ctrl+T"
    assert shortcuts.key("tools_menu") == "Ctrl+T"


def test_ctrl_t_opens_the_tools_menu(qtbot, make_window):
    window = make_window()

    _open_tools_by_key(qtbot, window, shortcuts.key("tools_menu"))


def test_ctrl_t_shortcut_is_bound_to_the_tools_menu(make_window):
    window = make_window()

    assert window._menu_shortcuts["tools_menu"].key() == QKeySequence("Ctrl+T")


def test_ctrl_t_opens_tools_when_the_user_changes_the_key_in_the_dialog(
    qtbot, make_window
):
    window = make_window()
    dialog = _show(qtbot, ShortcutsDialog())
    dialog.editors["tools_menu"].setKeySequence(QKeySequence("Ctrl+Alt+Y"))
    _button(dialog, QDialogButtonBox.StandardButton.Save).click()
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow, timeout=2000)

    assert shortcuts.key("tools_menu") == "Ctrl+Alt+Y"
    assert window._menu_shortcuts["tools_menu"].key() == QKeySequence(
        "Ctrl+Alt+Y"
    )
    _open_tools_by_key(qtbot, window, "Ctrl+Alt+Y")


def test_tools_menu_shortcut_is_editable_with_save(qtbot, make_window):
    window = make_window()
    dialog = _show(qtbot, ShortcutsDialog())

    dialog.editors["tools_menu"].setKeySequence(QKeySequence("Ctrl+Alt+Y"))
    _button(dialog, QDialogButtonBox.StandardButton.Save).click()

    assert shortcuts.key("tools_menu") == "Ctrl+Alt+Y"
    assert (
        window._menu_shortcuts["tools_menu"].key().toString() == "Ctrl+Alt+Y"
    )


# The shortcuts window lists the Tools menu


def test_shortcuts_window_lists_tools_menu_between_file_and_help(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())
    table = dialog.table
    names = [table.item(row, 0).text() for row in range(table.rowCount())]

    position = names.index("Tools menu")
    assert names[position - 1] == "File menu"
    assert names[position + 1] == "Help menu"


def test_shortcuts_window_shows_ctrl_t_for_tools_menu(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())

    assert dialog.editors["tools_menu"].keySequence().toString() == "Ctrl+T"


# Auto-Type moved to Ctrl+Shift+T


def test_ctrl_shift_t_runs_autotype(
    service, make_window, messages, monkeypatch
):
    window = _credential_window(service, make_window)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))

    QTest.keySequence(window, QKeySequence("Ctrl+Shift+T"))

    assert len(messages["question"]) == 1
    assert "Tab" in messages["question"][0]


def test_ctrl_t_does_not_run_autotype(
    qtbot, service, make_window, messages, monkeypatch
):
    window = _credential_window(service, make_window)
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))

    _open_tools_by_key(qtbot, window, "Ctrl+T")

    assert messages["question"] == []


def test_autotype_menu_item_keeps_the_ctrl_shift_t_shortcut(make_window):
    window = make_window()

    assert window.autotype_action.shortcut() == QKeySequence("Ctrl+Shift+T")


# Defaults are unique


def test_no_two_default_shortcuts_are_the_same():
    values = list(DEFAULTS.values())
    normalized = [QKeySequence(value).toString() for value in values]

    assert len(set(normalized)) == len(normalized)


def test_every_default_shortcut_is_a_valid_key_sequence():
    for name, value in DEFAULTS.items():
        assert not QKeySequence(value).isEmpty(), name


# Discarded widgets of the credential form


def _credential(**fields) -> Credential:
    values = {
        "id": uuid.uuid4(),
        "category_id": CATEGORY,
        "name": "Visa",
        "icon": ICON_NAMES[0],
        "description": "",
        "url": "",
        "username": "",
        "password": "",
        "version": 0,
    }
    values.update(fields)
    return Credential(**values)


def _other_kind() -> str:
    """Return a structure of another information type than the web login."""
    return next(
        item.kind
        for item in structures.STRUCTURES
        if structures.information_type(item.kind).key
        != structures.information_type("web_login").key
    )


def test_switching_structure_leaves_no_form_widget_as_a_loose_window(qtbot):
    before = set(QApplication.topLevelWidgets())
    dialog = CredentialDialog(_credential(), [(CATEGORY, "Wallet")], None)
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    old_widgets = dialog.findChildren(QWidget)
    other = _other_kind()

    dialog.info_type.setCurrentIndex(
        dialog.info_type.findData(structures.information_type(other).key)
    )
    dialog.structure.setCurrentIndex(dialog.structure.findData(other))
    qtbot.wait(50)

    loose = [
        widget
        for widget in QApplication.topLevelWidgets()
        if widget not in before and widget is not dialog and widget.isVisible()
    ]
    assert loose == []
    still_loose = [
        widget
        for widget in old_widgets
        if isValid(widget) and widget.isVisible() and widget.parent() is None
    ]
    assert still_loose == []


def test_discarded_widgets_are_hidden_before_they_are_detached(qtbot):
    dialog = CredentialDialog(_credential(), [(CATEGORY, "Wallet")], None)
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    old = list(dialog._dynamic)
    assert old, "the web login has dynamic fields"
    other = _other_kind()

    dialog.info_type.setCurrentIndex(
        dialog.info_type.findData(structures.information_type(other).key)
    )
    dialog.structure.setCurrentIndex(dialog.structure.findData(other))

    assert [
        widget for widget in old if isValid(widget) and widget.isVisible()
    ] == []
