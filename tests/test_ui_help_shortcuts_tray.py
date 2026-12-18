"""Tests of the Help menu, keyboard shortcuts, Tab order and the tray icon."""

import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QMenu,
    QMessageBox,
    QPushButton,
    QSystemTrayIcon,
)

from my_secure_passwords.config import (
    APP_NAME,
    APP_VERSION,
    REPOSITORY_URL,
    SUPPORT_EMAIL,
    WEBSITE_URL,
)
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Category, Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import app_controller
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.help_dialogs import (
    AboutDialog,
    ShortcutsDialog,
)
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"

# The rows of the Keyboard shortcuts window: (action, keys).
SHORTCUTS = [
    ("Lock", "Ctrl+L"),
    ("New category", "Ctrl+Shift+N"),
    ("New credential", "Ctrl+N"),
    ("Copy user name", "Ctrl+B"),
    ("Copy password", "Ctrl+C"),
    ("Open URL", "Ctrl+U"),
    ("Auto-Type", "Ctrl+Shift+T"),
    ("Connect with SSH", "Ctrl+Shift+H"),
    ("Search credentials", "Ctrl+F"),
    ("Save (in the edit windows)", "Ctrl+S"),
    ("Cancel (in the edit windows)", "Esc"),
    ("File menu", "Alt+A"),
    ("Tools menu", "Ctrl+T"),
    ("Help menu", "Alt+H"),
    ("User manual", "F1"),
    ("Minimize to the system tray", "Ctrl+M"),
]
# The last row is not editable: Tab moves between the two lists.
FIXED_ROW = ("Switch between the lists", "Tab")

# The toolbar and menu actions that carry the shortcuts of the window.
WINDOW_ACTIONS = {
    "Lock": "lock_action",
    "New category": "new_category_action",
    "New credential": "new_credential_action",
    "Copy user name": "copy_username_action",
    "Copy password": "copy_password_action",
    "Open URL": "open_url_action",
    "Auto-Type": "autotype_action",
    "Minimize to the system tray": "minimize_action",
    "User manual": "manual_action",
    "Search credentials": "search_action",
}

UNSAFE_URL_WARNING = "This credential has no valid web address."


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
def repository(tmp_path: Path):
    storage = SqliteRepository.create(tmp_path / "vault.msp")
    yield storage
    storage.close()


@pytest.fixture
def service(repository, kdf) -> VaultService:
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def board():
    """Return an in-memory clipboard; the real one is never touched."""
    return _FakeBoard()


@pytest.fixture
def make_window(qtbot, service, board):
    """Return a factory of shown and active windows over one vault."""
    created = []

    def build() -> MainWindow:
        session = Session(service)
        window = MainWindow(session, SecretClipboard(clipboard=board))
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
    """Record the message boxes and answer questions with ``answer``."""
    recorded = {"warning": [], "question": []}

    class RecordingBox(QMessageBox):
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


@pytest.fixture
def opened_urls(monkeypatch):
    """Record the addresses handed to the system browser."""
    urls = []

    class RecordingDesktop(main_window.QDesktopServices):
        @staticmethod
        def openUrl(url, *args, **kwargs):
            urls.append(url.toString())
            return True

    monkeypatch.setattr(main_window, "QDesktopServices", RecordingDesktop)
    return urls


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    """Return the default vault path, inside the temporary folder."""
    return tmp_path / "Documents" / "My Secure Passwords" / "vault.msp"


@pytest.fixture
def controller(qapp, tmp_path, vault, kdf, monkeypatch):
    """Yield a controller whose settings and vault stay in tmp_path."""
    monkeypatch.setattr(app_controller, "default_vault_path", lambda: vault)
    # Closing the window quits the application; the tests must not.
    monkeypatch.setattr(QApplication, "quit", lambda *args, **kwargs: None)
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    instance = AppController(qapp, settings, kdf)
    yield instance
    instance._release()
    if instance.window is not None:
        instance.window.close()
        instance.window = None
    if instance.unlock_dialog is not None:
        instance.unlock_dialog.close()
    qapp.removeEventFilter(instance)


def _dialog(monkeypatch, cls, change=None, accept=True):
    """Replace ``exec`` of a dialog class and record the instances."""
    captured = []

    def fake_exec(self, *args, **kwargs):
        captured.append(self)
        if change is not None:
            change(self)
        if accept:
            return QDialog.DialogCode.Accepted
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(cls, "exec", fake_exec)
    return captured


def _tray_available(monkeypatch, available: bool) -> None:
    """Pretend the desktop has, or has not, a system tray."""
    monkeypatch.setattr(
        QSystemTrayIcon,
        "isSystemTrayAvailable",
        staticmethod(lambda: available),
    )


def _menu_texts(menu: QMenu) -> list[str]:
    return [
        "-" if action.isSeparator() else action.text()
        for action in menu.actions()
    ]


def _action(menu: QMenu, text: str):
    return next(action for action in menu.actions() if action.text() == text)


def _select_category(window, name: str) -> None:
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    assert window.current_category().name == name


def _credential_window(service, make_window, **fields):
    """Return a window with the credential "Mail" selected in "Bank"."""
    values = {
        "description": "Work",
        "url": "mail.example.com",
        "username": "ana",
        "password": "s3cret-value",
    }
    values.update(fields)
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(category.id, "Mail", ICON_NAMES[0], **values)
    window = make_window()
    _select_category(window, "Bank")
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )
    return window


def _outcomes(dialog) -> list[str]:
    """Record whether the dialog was accepted or rejected."""
    outcomes = []
    dialog.accepted.connect(lambda: outcomes.append("accepted"))
    dialog.rejected.connect(lambda: outcomes.append("rejected"))
    return outcomes


def _show(qtbot, dialog):
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    dialog.activateWindow()
    qtbot.waitUntil(dialog.isActiveWindow, timeout=2000)
    return dialog


def _credential_dialog(qtbot, name="Mail", username="ana", password="x"):
    category_id = uuid.uuid4()
    credential = Credential(
        uuid.uuid4(),
        category_id,
        name,
        ICON_NAMES[0],
        username=username,
        password=password,
    )
    return _show(qtbot, CredentialDialog(credential, [(category_id, "Bank")]))


def _category_dialog(qtbot, name="Travel"):
    category = Category(uuid.uuid4(), name, ICON_NAMES[0])
    return _show(qtbot, CategoryDialog(category, [], False))


# Help menu


def test_menu_bar_has_file_tools_then_help(make_window):
    window = make_window()
    titles = [action.text() for action in window.menuBar().actions()]
    assert titles == ["File", "Tools", "Help"]


def test_help_menu_items_and_separator(make_window):
    window = make_window()
    assert _menu_texts(window.help_menu) == [
        "User manual",
        "Keyboard shortcuts",
        "-",
        "About",
        "Check for updates",
    ]


def test_user_manual_is_enabled_and_bound_to_f1(make_window):
    window = make_window()
    assert window.manual_action.isEnabled()
    assert window.manual_action.shortcut().toString() == "F1"


def test_check_for_updates_is_enabled(make_window):
    window = make_window()
    assert window.updates_action.isEnabled()


@pytest.fixture
def update_boxes(monkeypatch):
    """Record the update windows and press the button named in ``press``."""
    shown: list[dict] = []
    state = {"press": "ok"}

    class RecordingNotice(main_window.UpdateNotice):
        def exec(self, *args, **kwargs):
            buttons = sorted(b.text() for b in self.buttons())
            shown.append({"text": self.text(), "buttons": buttons})
            if state["press"] == "download" and self.download_button:
                self.download_button.click()
            else:
                self.ok_button.click()
            return 0

    monkeypatch.setattr(main_window, "UpdateNotice", RecordingNotice)
    return shown, state


def _site_says(monkeypatch, version: str | None) -> list[int]:
    """Make the web site answer ``version``, or fail when it is ``None``."""
    calls: list[int] = []

    def factory():
        def latest() -> str:
            calls.append(1)
            if version is None:
                raise main_window.updates.UpdateError("down")
            return version

        return latest

    monkeypatch.setattr(main_window.updates, "http_latest_version", factory)
    return calls


def test_the_installed_version_is_current_message(
    make_window, monkeypatch, update_boxes, opened_urls
):
    shown, _ = update_boxes
    calls = _site_says(monkeypatch, APP_VERSION)
    window = make_window()
    window.updates_action.trigger()
    assert calls == [1]
    assert shown == [
        {"text": "The installed version is up to date.", "buttons": ["OK"]}
    ]
    assert opened_urls == []


def test_a_different_version_offers_the_download(
    make_window, monkeypatch, update_boxes, opened_urls
):
    shown, _ = update_boxes
    _site_says(monkeypatch, "9.9.9")
    window = make_window()
    window.updates_action.trigger()
    assert shown == [
        {
            "text": "There is a newer version available for download.",
            "buttons": ["Download", "OK"],
        }
    ]
    # Closing the window with OK opens nothing.
    assert opened_urls == []


def test_the_download_button_opens_the_site_in_the_browser(
    make_window, monkeypatch, update_boxes, opened_urls
):
    _, state = update_boxes
    state["press"] = "download"
    _site_says(monkeypatch, "9.9.9")
    window = make_window()
    window.updates_action.trigger()
    assert opened_urls == [WEBSITE_URL]
    assert WEBSITE_URL.startswith("https://mysecurepasswords.")


def test_a_failed_check_warns_and_shows_no_result(
    make_window, monkeypatch, update_boxes, messages
):
    shown, _ = update_boxes
    _site_says(monkeypatch, None)
    window = make_window()
    window.updates_action.trigger()
    assert shown == []
    assert len(messages["warning"]) == 1
    assert "update service could not be reached" in messages["warning"][0]


def test_the_update_check_sends_nothing_when_not_asked(
    make_window, monkeypatch, update_boxes
):
    calls = _site_says(monkeypatch, APP_VERSION)
    make_window()
    assert calls == []


def test_the_update_window_has_no_download_button_when_current(qtbot):
    notice = main_window.UpdateNotice(False)
    qtbot.addWidget(notice)
    assert notice.download_button is None
    assert not notice.wants_download


def test_keyboard_shortcuts_and_about_are_enabled(make_window):
    window = make_window()
    assert window.shortcuts_action.isEnabled()
    assert window.about_action.isEnabled()


def test_help_menu_items_have_icons(make_window):
    window = make_window()
    for action in window.help_menu.actions():
        if not action.isSeparator():
            assert not action.icon().isNull(), action.text()


def test_keyboard_shortcuts_item_opens_the_shortcuts_window(
    make_window, monkeypatch
):
    window = make_window()
    opened = _dialog(monkeypatch, ShortcutsDialog, accept=False)
    window.shortcuts_action.trigger()
    assert len(opened) == 1
    assert opened[0].windowTitle() == "Keyboard shortcuts"


def test_about_item_opens_the_about_window(make_window, monkeypatch):
    window = make_window()
    opened = _dialog(monkeypatch, AboutDialog, accept=False)
    window.about_action.trigger()
    assert len(opened) == 1
    assert opened[0].windowTitle() == "About"


def test_about_shows_name_version_license_and_addresses(qtbot):
    dialog = _show(qtbot, AboutDialog())
    text = dialog.text.text()
    assert APP_NAME in text
    assert f"Version {APP_VERSION}" in text
    assert "GNU General Public License, version 3" in text
    for address in (WEBSITE_URL, REPOSITORY_URL, f"mailto:{SUPPORT_EMAIL}"):
        assert f"href='{address}'" in text
    assert dialog.text.openExternalLinks()


def test_shortcuts_window_lists_every_action(qtbot):
    dialog = _show(qtbot, ShortcutsDialog())
    table = dialog.table
    names = [table.item(row, 0).text() for row in range(table.rowCount())]
    keys = [
        table.cellWidget(row, 1).keySequence().toString()
        for row in range(len(SHORTCUTS))
    ]
    assert names == [name for name, _key in SHORTCUTS] + [FIXED_ROW[0]]
    assert keys == [key for _name, key in SHORTCUTS]
    assert table.item(len(SHORTCUTS), 1).text() == FIXED_ROW[1]


def test_shortcuts_window_matches_the_real_shortcuts(make_window):
    window = make_window()
    keys = dict(SHORTCUTS)
    for text, attribute in WINDOW_ACTIONS.items():
        action = getattr(window, attribute)
        assert action.shortcut().toString() == keys[text], text


# Tab order


def test_window_opens_with_the_category_list_focused(make_window):
    window = make_window()
    assert QApplication.focusWidget() is window.category_tree


def test_tab_moves_from_categories_to_credentials(service, make_window):
    window = _credential_window(service, make_window)
    window.category_tree.setFocus()
    QTest.keyClick(window.category_tree, Qt.Key.Key_Tab)
    assert QApplication.focusWidget() is window.credential_list


def test_tab_moves_from_credentials_back_to_categories(service, make_window):
    window = _credential_window(service, make_window)
    window.credential_list.setFocus()
    QTest.keyClick(window.credential_list, Qt.Key.Key_Tab)
    assert QApplication.focusWidget() is window.category_tree


def test_shift_tab_moves_from_credentials_to_categories(service, make_window):
    window = _credential_window(service, make_window)
    window.credential_list.setFocus()
    QTest.keyClick(
        window.credential_list,
        Qt.Key.Key_Tab,
        Qt.KeyboardModifier.ShiftModifier,
    )
    assert QApplication.focusWidget() is window.category_tree


# Shortcuts of the main window


def test_ctrl_l_locks_the_vault(make_window):
    window = make_window()
    QTest.keySequence(window, QKeySequence("Ctrl+L"))
    assert window._session.is_locked


def test_ctrl_shift_n_opens_the_new_category_editor(make_window, monkeypatch):
    window = make_window()
    opened = _dialog(monkeypatch, CategoryDialog, accept=False)
    QTest.keySequence(window, QKeySequence("Ctrl+Shift+N"))
    assert len(opened) == 1
    assert opened[0].windowTitle() == "New category"


def test_ctrl_n_opens_the_new_credential_editor(
    service, make_window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    opened = _dialog(monkeypatch, CredentialDialog, accept=False)
    QTest.keySequence(window, QKeySequence("Ctrl+N"))
    assert len(opened) == 1
    assert opened[0].windowTitle() == "New credential"


def test_ctrl_n_without_a_category_opens_nothing(make_window, monkeypatch):
    window = make_window()
    opened = _dialog(monkeypatch, CredentialDialog, accept=False)
    QTest.keySequence(window, QKeySequence("Ctrl+N"))
    assert opened == []


def test_ctrl_b_copies_the_user_name(service, make_window, board):
    window = _credential_window(service, make_window)
    QTest.keySequence(window, QKeySequence("Ctrl+B"))
    assert board.text() == "ana"


def test_ctrl_c_copies_the_password(service, make_window, board):
    window = _credential_window(service, make_window)
    QTest.keySequence(window, QKeySequence("Ctrl+C"))
    assert board.text() == "s3cret-value"


def test_ctrl_u_opens_the_selected_address(service, make_window, opened_urls):
    window = _credential_window(
        service, make_window, url="https://example.com/login"
    )
    QTest.keySequence(window, QKeySequence("Ctrl+U"))
    assert opened_urls == ["https://example.com/login"]


@pytest.mark.parametrize(
    "url",
    ["", "file:///C:/Windows/System32/calc.exe", "javascript:alert(1)"],
)
def test_ctrl_u_never_opens_an_unsafe_address(
    service, make_window, opened_urls, messages, url
):
    window = _credential_window(service, make_window, url=url)
    QTest.keySequence(window, QKeySequence("Ctrl+U"))
    assert opened_urls == []
    assert messages["warning"] == [UNSAFE_URL_WARNING]


@pytest.mark.parametrize("keys", ["Ctrl+B", "Ctrl+C", "Ctrl+U"])
def test_credential_shortcuts_do_nothing_without_a_selection(
    make_window, board, opened_urls, messages, keys
):
    window = make_window()
    board.setText("untouched")
    QTest.keySequence(window, QKeySequence(keys))
    assert board.text() == "untouched"
    assert opened_urls == []
    assert messages["warning"] == []


@pytest.mark.parametrize(
    ("keys", "menu_name"),
    [("Alt+A", "file_menu"), ("Alt+H", "help_menu")],
)
def test_alt_keys_open_the_menus(make_window, qtbot, keys, menu_name):
    window = make_window()
    menu = getattr(window, menu_name)
    QTest.keySequence(window, QKeySequence(keys))
    try:
        qtbot.waitUntil(menu.isVisible, timeout=2000)
    finally:
        menu.hide()


# Dialog shortcuts


def _save(dialog) -> QPushButton:
    box = dialog.findChild(QDialogButtonBox)
    return box.button(QDialogButtonBox.StandardButton.Save)


def _cancel(dialog) -> QPushButton:
    box = dialog.findChild(QDialogButtonBox)
    return box.button(QDialogButtonBox.StandardButton.Cancel)


# Key presses do not reach the buttons of a dialog on the offscreen platform,
# so the shortcuts are checked on the buttons: Ctrl+S saves, Esc cancels.


def test_save_and_cancel_have_the_shortcuts(qtbot):
    dialog = _credential_dialog(qtbot)
    assert _save(dialog).shortcut().toString() == "Ctrl+S"
    assert _cancel(dialog).shortcut().toString() == "Esc"


def test_save_accepts_a_complete_credential(qtbot):
    dialog = _credential_dialog(qtbot)
    outcomes = _outcomes(dialog)
    _save(dialog).click()
    assert outcomes == ["accepted"]


@pytest.mark.parametrize(
    ("field", "value"),
    [("name", ""), ("username", ""), ("password", "")],
)
def test_disabled_save_does_not_accept_an_incomplete_credential(
    qtbot, field, value
):
    values = {"name": "Mail", "username": "ana", "password": "x"}
    values[field] = value
    dialog = _credential_dialog(qtbot, **values)
    outcomes = _outcomes(dialog)
    assert not _save(dialog).isEnabled()
    _save(dialog).click()
    assert outcomes == []


def test_cancel_rejects_the_credential_dialog(qtbot):
    dialog = _credential_dialog(qtbot)
    outcomes = _outcomes(dialog)
    _cancel(dialog).click()
    assert outcomes == ["rejected"]


def test_save_accepts_a_named_category(qtbot):
    dialog = _category_dialog(qtbot)
    outcomes = _outcomes(dialog)
    _save(dialog).click()
    assert outcomes == ["accepted"]


def test_disabled_save_does_not_accept_a_category_without_name(qtbot):
    dialog = _category_dialog(qtbot, name="")
    outcomes = _outcomes(dialog)
    assert not _save(dialog).isEnabled()
    _save(dialog).click()
    assert outcomes == []


def test_cancel_rejects_the_category_dialog(qtbot):
    dialog = _category_dialog(qtbot)
    outcomes = _outcomes(dialog)
    _cancel(dialog).click()
    assert outcomes == ["rejected"]


# System tray


def test_minimize_to_tray_hides_the_window_and_shows_the_icon(
    make_window, monkeypatch
):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    assert not window.isVisible()
    assert window._tray.isVisible()


def test_ctrl_m_sends_the_window_to_the_tray(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    QTest.keySequence(window, QKeySequence("Ctrl+M"))
    assert not window.isVisible()
    assert window._tray.isVisible()


def test_minimize_button_sends_the_window_to_the_tray(
    make_window, qtbot, monkeypatch
):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.showMinimized()
    qtbot.waitUntil(
        lambda: window._tray is not None and window._tray.isVisible(),
        timeout=2000,
    )
    assert not window.isVisible()


def test_minimize_to_tray_reuses_one_icon(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    tray = window._tray
    window.restore_from_tray()
    window.minimize_to_tray()
    assert window._tray is tray


@pytest.mark.parametrize(
    "reason",
    [
        QSystemTrayIcon.ActivationReason.Trigger,
        QSystemTrayIcon.ActivationReason.DoubleClick,
    ],
)
def test_click_on_the_icon_restores_the_window(
    make_window, monkeypatch, reason
):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    window._tray.activated.emit(reason)
    assert window.isVisible()
    assert not window._tray.isVisible()


def test_context_click_on_the_icon_does_not_restore(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    window._tray.activated.emit(QSystemTrayIcon.ActivationReason.Context)
    assert not window.isVisible()
    assert window._tray.isVisible()


def test_tray_menu_offers_restore_lock_and_quit(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    assert _menu_texts(window._tray.contextMenu()) == [
        "Restore",
        "Lock",
        "-",
        "Quit",
    ]


def test_tray_restore_item_shows_the_window(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    tray = window._tray
    _action(tray.contextMenu(), "Restore").trigger()
    assert window.isVisible()
    assert not tray.isVisible()


def test_tray_lock_item_locks_the_vault(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    _action(window._tray.contextMenu(), "Lock").trigger()
    assert window._session.is_locked


def test_tray_quit_item_closes_the_window(make_window, qtbot, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    with qtbot.waitSignal(window.closed, timeout=1000):
        _action(window._tray.contextMenu(), "Quit").trigger()


def test_wipe_removes_the_tray_icon(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    tray = window._tray
    window.wipe()
    assert not tray.isVisible()


def test_closing_the_window_removes_the_tray_icon(make_window, monkeypatch):
    _tray_available(monkeypatch, True)
    window = make_window()
    window.minimize_to_tray()
    tray = window._tray
    window.close()
    assert not tray.isVisible()


def test_automatic_lock_removes_the_tray_icon(
    controller, qtbot, vault, kdf, monkeypatch
):
    _tray_available(monkeypatch, True)
    _create_vault_file(vault, kdf)
    controller.start()
    unlock = controller.unlock_dialog
    unlock.password.setText(PASSWORD)
    unlock.submit.click()
    qtbot.waitUntil(lambda: controller.window is not None, timeout=5000)
    window = controller.window
    window.minimize_to_tray()
    assert window._tray.isVisible()

    seen = []
    original = MainWindow.wipe

    def spy(self):
        original(self)
        seen.append(self._tray.isVisible())

    monkeypatch.setattr(MainWindow, "wipe", spy)
    controller.session.lock()
    qtbot.waitUntil(lambda: controller.window is None, timeout=5000)
    assert seen == [False]


def test_without_a_system_tray_minimize_is_a_plain_minimize(
    make_window, monkeypatch
):
    _tray_available(monkeypatch, False)
    window = make_window()
    window.minimize_to_tray()
    assert window.isMinimized()
    assert window._tray is None


def test_without_a_system_tray_ctrl_m_only_minimizes(make_window, monkeypatch):
    _tray_available(monkeypatch, False)
    window = make_window()
    QTest.keySequence(window, QKeySequence("Ctrl+M"))
    assert window.isMinimized()
    assert window._tray is None


def test_without_a_system_tray_the_button_creates_no_icon(
    make_window, qtbot, monkeypatch
):
    _tray_available(monkeypatch, False)
    window = make_window()
    window.showMinimized()
    qtbot.waitUntil(window.isMinimized, timeout=2000)
    qtbot.wait(50)
    assert window._tray is None


def _create_vault_file(path: Path, kdf) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()
