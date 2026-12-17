"""Tests of the main window: categories, credentials and their menus."""

from pathlib import Path

import pytest
from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import (
    QAction,
    QColor,
    QDesktopServices,
    QGuiApplication,
)
from PySide6.QtWidgets import (
    QDialog,
    QMenu,
    QMessageBox,
    QTreeWidget,
    QTreeWidgetItemIterator,
)

from my_secure_passwords.core.errors import VaultError
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import theme
from my_secure_passwords.ui.components.busy import BusyNotice
from my_secure_passwords.ui.icons import ICON_NAMES, icon
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.password_dialog import (
    ChangePasswordDialog,
)
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
CATEGORY_NOT_EMPTY = (
    "Only an empty category can be deleted. Remove its credentials "
    "and subcategories first."
)
UNSAFE_URL_WARNING = "This credential has no valid web address."


@pytest.fixture
def repository(tmp_path: Path):
    storage = SqliteRepository.create(tmp_path / "vault.msp")
    yield storage
    storage.close()


@pytest.fixture
def service(repository, kdf) -> VaultService:
    return VaultService.create(repository, PASSWORD, kdf)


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
def board():
    """Return an in-memory clipboard; the real one is never touched."""
    return _FakeBoard()


@pytest.fixture
def make_window(qtbot, service, board):
    """Return a factory of shown windows over the same vault."""
    created = []

    def build() -> MainWindow:
        session = Session(service)
        window = MainWindow(session, SecretClipboard(clipboard=board))
        qtbot.addWidget(window)
        window.show()
        # Item rectangles are only known once the window is laid out.
        qtbot.waitExposed(window)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


@pytest.fixture
def window(make_window):
    return make_window()


@pytest.fixture
def menus(monkeypatch):
    """Record the context menus instead of showing them.

    The window builds its menus with the name ``QMenu`` from its module, so
    that name is replaced by a subclass whose ``exec`` only records the
    menu. Patching ``QMenu.exec`` itself does not reach the C++ method.
    """
    shown = []

    class RecordingMenu(QMenu):
        def exec(self, *args, **kwargs):
            shown.append(self)
            return None

    monkeypatch.setattr(main_window, "QMenu", RecordingMenu)
    return shown


@pytest.fixture
def messages(monkeypatch):
    """Record the message boxes and answer questions with ``answer``."""
    recorded = {
        "warning": [],
        "question": [],
        "answer": QMessageBox.StandardButton.Yes,
    }

    class RecordingBox(QMessageBox):
        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def question(parent, title, text, *args, **kwargs):
            recorded["question"].append(text)
            return recorded["answer"]

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def opened_urls(monkeypatch):
    """Record the addresses handed to the system browser."""
    urls = []

    class RecordingDesktop(QDesktopServices):
        @staticmethod
        def openUrl(url, *args, **kwargs):
            urls.append(url.toString())
            return True

    monkeypatch.setattr(main_window, "QDesktopServices", RecordingDesktop)
    return urls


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


def _items(tree: QTreeWidget) -> list:
    iterator = QTreeWidgetItemIterator(tree)
    result = []
    while iterator.value() is not None:
        result.append(iterator.value())
        iterator += 1
    return result


def _find(tree: QTreeWidget, name: str):
    for item in _items(tree):
        if item.text(0) == name:
            return item
    raise AssertionError(f"no item named {name!r}")


def _top_names(tree: QTreeWidget) -> list[str]:
    return [
        tree.topLevelItem(row).text(0)
        for row in range(tree.topLevelItemCount())
    ]


def _names(tree: QTreeWidget) -> list[str]:
    return [item.text(0) for item in _items(tree)]


def _credential_names(window) -> list[str]:
    return _top_names(window.credential_list)


def _menu_texts(menu: QMenu) -> list[str]:
    return [
        "-" if action.isSeparator() else action.text()
        for action in menu.actions()
    ]


def _right_click(tree: QTreeWidget, item) -> None:
    tree.customContextMenuRequested.emit(tree.visualItemRect(item).center())


def _double_click(tree: QTreeWidget, item) -> None:
    """Emit the double click of an item.

    Synthetic double-click events are not turned into ``itemDoubleClicked``
    by the offscreen platform, so the signal is emitted directly.
    """
    tree.itemDoubleClicked.emit(item, 0)


def _select_category(window, name: str) -> None:
    window.category_tree.setCurrentItem(_find(window.category_tree, name))


def _select_first_credential(window) -> None:
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )


def _credential_window(service, make_window, **fields):
    """Return a window with one credential "Mail" selected in "Bank"."""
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
    _select_first_credential(window)
    return window


# Layout and ordering


def test_empty_vault_shows_no_categories(window):
    assert window.category_tree.topLevelItemCount() == 0
    assert window.credential_list.topLevelItemCount() == 0


def test_empty_vault_disables_new_credential(window):
    assert window.new_category_action.isEnabled()
    assert not window.new_credential_action.isEnabled()


def test_root_categories_are_in_ascending_order(service, make_window):
    for name in ("gamma", "Beta", "alpha"):
        service.add_category(name, ICON_NAMES[0])
    window = make_window()
    assert _top_names(window.category_tree) == ["alpha", "Beta", "gamma"]


def test_subcategories_are_listed_under_their_parent(service, make_window):
    alpha = service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("zeta", ICON_NAMES[0], parent_id=alpha.id)
    service.add_category("Eta", ICON_NAMES[0], parent_id=alpha.id)
    service.add_category("Beta", ICON_NAMES[0])
    window = make_window()
    alpha_item = _find(window.category_tree, "Alpha")
    assert alpha_item.parent() is None
    children = [
        alpha_item.child(row).text(0) for row in range(alpha_item.childCount())
    ]
    assert children == ["Eta", "zeta"]
    assert _top_names(window.category_tree) == ["Alpha", "Beta"]


def test_category_items_show_their_icon(service, make_window):
    service.add_category("Bank", ICON_NAMES[4])
    window = make_window()
    assert not _find(window.category_tree, "Bank").icon(0).isNull()


def test_credentials_are_listed_in_ascending_order(service, make_window):
    category = service.add_category("Bank", ICON_NAMES[0])
    for name in ("Zulu", "alpha", "Mike"):
        service.add_credential(category.id, name, ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    assert _credential_names(window) == ["alpha", "Mike", "Zulu"]


def test_credential_columns_are_name_structure_user_and_url(
    service, make_window
):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(
        category.id,
        "Mail",
        ICON_NAMES[0],
        url="mail.example.com",
        username="ana",
        password="x",
    )
    window = make_window()
    _select_category(window, "Bank")
    headers = [
        window.credential_list.headerItem().text(column) for column in range(4)
    ]
    assert headers == ["Name", "Credential structure", "User name", "URL"]
    row = window.credential_list.topLevelItem(0)
    assert [row.text(column) for column in range(4)] == [
        "Mail",
        "Website user name and password",
        "ana",
        "mail.example.com",
    ]


def test_selected_category_shows_only_its_credentials(service, make_window):
    bank = service.add_category("Bank", ICON_NAMES[0])
    work = service.add_category("Work", ICON_NAMES[0])
    service.add_credential(bank.id, "Bank card", ICON_NAMES[0])
    service.add_credential(work.id, "VPN", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Work")
    assert _credential_names(window) == ["VPN"]


def test_new_credential_needs_a_selected_category(service, make_window):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    assert window.new_credential_action.isEnabled()
    window.category_tree.setCurrentItem(None)
    window.reload_credentials()
    assert not window.new_credential_action.isEnabled()


def test_toolbar_shortcuts(window):
    actions = {
        action.text(): action for action in window.findChildren(QAction)
    }
    assert actions["New category"].shortcut().toString() == "Ctrl+Shift+N"
    assert actions["New credential"].shortcut().toString() == "Ctrl+N"
    assert actions["Lock"].shortcut().toString() == "Ctrl+L"


def test_wipe_empties_both_trees(service, make_window):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(category.id, "Mail", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    window.wipe()
    assert window.category_tree.topLevelItemCount() == 0
    assert window.credential_list.topLevelItemCount() == 0
    assert window.current_category() is None
    assert window.current_credential() is None


# Context menus


def test_category_menu_items(service, make_window, menus):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Bank"))
    assert len(menus) == 1
    assert _menu_texts(menus[0]) == [
        "Edit",
        "Duplicate",
        "Delete",
        "-",
        "New category",
    ]


def test_credential_menu_items_with_separator(service, make_window, menus):
    window = _credential_window(service, make_window)
    _right_click(
        window.credential_list, window.credential_list.topLevelItem(0)
    )
    assert _menu_texts(menus[-1]) == [
        "Copy user name",
        "Copy password",
        "Open URL",
        "Auto-Type",
        "Connect with SSH",
        "-",
        "Edit",
        "Duplicate",
        "Delete",
        "-",
        "New credential",
    ]


def test_empty_category_area_menu_offers_only_new_category(window, menus):
    window.category_tree.customContextMenuRequested.emit(
        window.category_tree.rect().bottomRight()
    )
    assert len(menus) == 1
    assert _menu_texts(menus[0]) == ["New category"]
    assert menus[0].actions()[0].isEnabled()


def test_empty_credential_area_menu_offers_only_new_credential(
    service, make_window, menus
):
    _credential_window(service, make_window)
    window = make_window()
    _select_category(window, "Bank")
    window.credential_list.customContextMenuRequested.emit(
        window.credential_list.rect().bottomRight()
    )
    assert _menu_texts(menus[-1]) == ["New credential"]
    assert menus[-1].actions()[0].isEnabled()


def test_empty_credential_area_menu_is_disabled_without_a_category(
    make_window, menus
):
    window = make_window()
    window.credential_list.customContextMenuRequested.emit(
        window.credential_list.rect().bottomRight()
    )
    assert _menu_texts(menus[-1]) == ["New credential"]
    assert not menus[-1].actions()[0].isEnabled()


def test_popup_on_an_item_builds_the_item_menu(service, make_window, menus):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    tree = window.category_tree
    item = _find(tree, "Bank")
    position = tree.visualItemRect(item).center()
    window._popup(
        tree, window.category_menu, window.category_area_menu, position
    )
    assert _menu_texts(menus[-1]) == [
        "Edit",
        "Duplicate",
        "Delete",
        "-",
        "New category",
    ]


def test_popup_on_empty_space_builds_the_area_menu(
    service, make_window, menus
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    tree = window.category_tree
    empty = tree.viewport().rect().bottomRight()
    assert tree.itemAt(empty) is None
    window._popup(tree, window.category_menu, window.category_area_menu, empty)
    assert _menu_texts(menus[-1]) == ["New category"]


def test_popup_on_empty_credential_space_builds_the_area_menu(
    service, make_window, menus
):
    _credential_window(service, make_window)
    window = make_window()
    _select_category(window, "Bank")
    tree = window.credential_list
    empty = tree.viewport().rect().bottomRight()
    assert tree.itemAt(empty) is None
    window._popup(
        tree, window.credential_menu, window.credential_area_menu, empty
    )
    assert _menu_texts(menus[-1]) == ["New credential"]


def test_new_category_item_of_the_category_menu_opens_the_editor(
    service, make_window, menus, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Bank"))
    opened = _dialog(monkeypatch, CategoryDialog, accept=False)
    new_action = menus[-1].actions()[-1]
    assert new_action.text() == "New category"
    new_action.trigger()
    assert len(opened) == 1
    assert opened[0].windowTitle() == "New category"


def test_new_category_of_the_area_menu_opens_the_editor(
    service, make_window, menus, monkeypatch
):
    window = make_window()
    opened = _dialog(monkeypatch, CategoryDialog, accept=False)
    window.category_tree.customContextMenuRequested.emit(
        window.category_tree.rect().bottomRight()
    )
    menus[-1].actions()[0].trigger()
    assert len(opened) == 1
    assert opened[0].windowTitle() == "New category"


def test_new_credential_action_is_disabled_without_category(
    make_window, menus
):
    window = make_window()
    window.category_tree.customContextMenuRequested.emit(
        window.category_tree.rect().bottomRight()
    )
    assert not window.new_credential_action.isEnabled()


def test_credential_menu_new_action_opens_the_new_credential_editor(
    service, make_window, menus, monkeypatch
):
    window = _credential_window(service, make_window)
    _right_click(
        window.credential_list, window.credential_list.topLevelItem(0)
    )
    opened = _dialog(monkeypatch, CredentialDialog, accept=False)
    new_action = menus[-1].actions()[-1]
    assert new_action.text() == "New credential"
    new_action.trigger()
    assert len(opened) == 1
    assert opened[0].windowTitle() == "New credential"


def test_right_click_selects_the_item(service, make_window, menus):
    service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("Beta", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Beta"))
    assert window.current_category().name == "Beta"


# Double click


def test_double_click_category_opens_its_editor(
    qtbot, service, make_window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    captured = _dialog(monkeypatch, CategoryDialog, accept=False)
    _double_click(window.category_tree, _find(window.category_tree, "Bank"))
    assert len(captured) == 1
    assert captured[0].name.text() == "Bank"
    assert captured[0].windowTitle() == "Edit category"


def test_double_click_credential_opens_its_editor(
    qtbot, service, make_window, monkeypatch
):
    window = _credential_window(service, make_window)
    captured = _dialog(monkeypatch, CredentialDialog, accept=False)
    _double_click(
        window.credential_list, window.credential_list.topLevelItem(0)
    )
    assert len(captured) == 1
    assert captured[0].name.text() == "Mail"
    assert captured[0].windowTitle() == "Edit credential"


# Categories


def test_new_category_is_created_and_selected(window, monkeypatch):
    def fill(dialog):
        dialog.name.setText("Travel")
        dialog.icons.select(ICON_NAMES[10])

    _dialog(monkeypatch, CategoryDialog, change=fill)
    window.new_category()
    assert window.current_category().name == "Travel"
    assert window.current_category().icon == ICON_NAMES[10]


def test_edit_category_renames_it(service, make_window, monkeypatch):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")

    def rename(dialog):
        dialog.name.setText("Banks")

    _dialog(monkeypatch, CategoryDialog, change=rename)
    window.edit_category()
    assert _top_names(window.category_tree) == ["Banks"]


def test_cancelled_category_edit_changes_nothing(
    service, make_window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")

    def rename(dialog):
        dialog.name.setText("Banks")

    _dialog(monkeypatch, CategoryDialog, change=rename, accept=False)
    window.edit_category()
    assert _top_names(window.category_tree) == ["Bank"]


def test_duplicate_category_copies_name_and_icon(service, make_window):
    service.add_category("Bank", ICON_NAMES[4])
    window = make_window()
    _select_category(window, "Bank")
    window.duplicate_category()
    assert _top_names(window.category_tree) == ["Bank", "Bank"]
    assert {category.icon for category in service.categories()} == {
        ICON_NAMES[4]
    }


def test_duplicate_subcategory_stays_in_its_parent(service, make_window):
    alpha = service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("Child", ICON_NAMES[1], parent_id=alpha.id)
    window = make_window()
    _select_category(window, "Child")
    window.duplicate_category()
    alpha_item = _find(window.category_tree, "Alpha")
    assert [alpha_item.child(row).text(0) for row in range(2)] == [
        "Child",
        "Child",
    ]


def test_delete_empty_category_after_confirmation(
    service, make_window, messages
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    window.delete_category()
    assert messages["question"] == ['Move "Bank" to the trash?']
    assert _top_names(window.category_tree) == []


def test_refused_confirmation_keeps_the_category(
    service, make_window, messages
):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    messages["answer"] = QMessageBox.StandardButton.No
    window.delete_category()
    assert _top_names(window.category_tree) == ["Bank"]


def test_category_with_credentials_cannot_be_deleted(
    service, make_window, messages
):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(category.id, "Mail", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")
    window.delete_category()
    assert messages["warning"] == [CATEGORY_NOT_EMPTY]
    assert _top_names(window.category_tree) == ["Bank"]


def test_category_with_subcategories_cannot_be_deleted(
    service, make_window, messages
):
    alpha = service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("Child", ICON_NAMES[0], parent_id=alpha.id)
    window = make_window()
    _select_category(window, "Alpha")
    window.delete_category()
    assert messages["warning"] == [CATEGORY_NOT_EMPTY]
    assert _names(window.category_tree) == ["Alpha", "Child"]


# Credentials


def test_new_credential_is_created_in_the_selected_category(
    service, make_window, monkeypatch
):
    bank = service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _select_category(window, "Bank")

    def fill(dialog):
        dialog.name.setText("Netflix")
        dialog.username.setText("ana")

    _dialog(monkeypatch, CredentialDialog, change=fill)
    window.new_credential()
    assert _credential_names(window) == ["Netflix"]
    assert service.credentials(bank.id)[0].name == "Netflix"


def test_edit_credential_saves_the_changes(service, make_window, monkeypatch):
    window = _credential_window(service, make_window, username="a")

    def change(dialog):
        dialog.username.setText("ana.maria")

    _dialog(monkeypatch, CredentialDialog, change=change)
    window.edit_credential()
    category_id = window.current_category().id
    assert service.credentials(category_id)[0].username == "ana.maria"


def test_duplicate_credential_copies_every_field(service, make_window):
    window = _credential_window(service, make_window)
    window.duplicate_credential()
    category_id = window.current_category().id
    copies = service.credentials(category_id)
    assert len(copies) == 2
    assert {copy.password for copy in copies} == {"s3cret-value"}
    assert {copy.url for copy in copies} == {"mail.example.com"}
    assert len({copy.id for copy in copies}) == 2


def test_delete_credential_after_confirmation(service, make_window, messages):
    window = _credential_window(service, make_window)
    category_id = window.current_category().id
    window.delete_credential()
    assert messages["question"] == ['Move "Mail" to the trash?']
    assert service.credentials(category_id) == []


def test_refused_credential_deletion_keeps_it(service, make_window, messages):
    window = _credential_window(service, make_window)
    category_id = window.current_category().id
    messages["answer"] = QMessageBox.StandardButton.No
    window.delete_credential()
    assert len(service.credentials(category_id)) == 1


# Copying and opening


def test_copy_user_name_puts_it_on_the_clipboard(service, make_window, board):
    window = _credential_window(service, make_window)
    window.copy_username()
    assert board.text() == "ana"


def test_copy_password_puts_it_on_the_clipboard(service, make_window, board):
    window = _credential_window(service, make_window)
    window.copy_password()
    assert board.text() == "s3cret-value"


def test_copy_is_refused_when_the_vault_is_locked(service, make_window, board):
    window = _credential_window(service, make_window)
    board.setText("untouched")
    window._session.lock()
    window.copy_password()
    window.copy_username()
    assert board.text() == "untouched"


@pytest.mark.parametrize(
    ("url", "opened"),
    [
        ("https://example.com/login", "https://example.com/login"),
        ("http://intranet.example.com", "http://intranet.example.com"),
        ("example.com", "https://example.com"),
    ],
)
def test_web_address_is_opened(service, make_window, opened_urls, url, opened):
    window = _credential_window(service, make_window, url=url)
    window.open_url()
    assert opened_urls == [opened]


@pytest.mark.parametrize(
    "url",
    [
        "",
        "file:///C:/Windows/System32/calc.exe",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "C:\\Windows\\System32\\calc.exe",
        "\\\\server\\share\\file.txt",
    ],
)
def test_unsafe_address_is_not_opened(
    service, make_window, opened_urls, messages, url
):
    window = _credential_window(service, make_window, url=url)
    window.open_url()
    assert opened_urls == []
    assert messages["warning"] == [UNSAFE_URL_WARNING]


# Lock and change password


def test_lock_action_locks_the_session(make_window):
    window = make_window()
    lock = next(
        action
        for action in window.findChildren(QAction)
        if action.text() == "Lock"
    )
    lock.trigger()
    assert window._session.is_locked


def test_closing_the_window_emits_closed(make_window, qtbot):
    window = make_window()
    with qtbot.waitSignal(window.closed, timeout=1000):
        window.close()


def test_change_password_passes_both_passwords(make_window, monkeypatch):
    window = make_window()
    calls = []

    def fill(dialog):
        dialog.current.setText("old one")
        dialog.new.setText("new password")
        dialog.repeat.setText("new password")

    _dialog(monkeypatch, ChangePasswordDialog, change=fill)
    monkeypatch.setattr(
        VaultService,
        "change_password",
        lambda self, current, new, kdf=None: calls.append((current, new)),
    )
    window.change_password()
    assert calls == [("old one", "new password")]


def test_cancelled_change_password_does_nothing(make_window, monkeypatch):
    window = make_window()
    calls = []
    _dialog(monkeypatch, ChangePasswordDialog, accept=False)
    monkeypatch.setattr(
        VaultService,
        "change_password",
        lambda self, current, new, kdf=None: calls.append((current, new)),
    )
    window.change_password()
    assert calls == []


# Category delete menu


def _delete_enabled(menu: QMenu) -> bool:
    return next(
        action.isEnabled()
        for action in menu.actions()
        if action.text() == "Delete"
    )


def test_delete_is_enabled_for_an_empty_category(service, make_window, menus):
    service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Bank"))
    assert _delete_enabled(menus[-1])


def test_delete_is_disabled_for_a_category_with_credentials(
    service, make_window, menus
):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(category.id, "Mail", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Bank"))
    assert not _delete_enabled(menus[-1])


def test_delete_is_disabled_for_a_category_with_subcategories(
    service, make_window, menus
):
    alpha = service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("Child", ICON_NAMES[0], parent_id=alpha.id)
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Alpha"))
    assert not _delete_enabled(menus[-1])


def test_delete_is_enabled_for_an_empty_subcategory(
    service, make_window, menus
):
    alpha = service.add_category("Alpha", ICON_NAMES[0])
    service.add_category("Child", ICON_NAMES[0], parent_id=alpha.id)
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Child"))
    assert _delete_enabled(menus[-1])


def test_disabled_delete_does_not_delete(
    service, make_window, menus, messages
):
    category = service.add_category("Bank", ICON_NAMES[0])
    service.add_credential(category.id, "Mail", ICON_NAMES[0])
    window = make_window()
    _right_click(window.category_tree, _find(window.category_tree, "Bank"))
    assert not _delete_enabled(menus[-1])
    window.delete_category()
    assert messages["warning"] == [CATEGORY_NOT_EMPTY]
    assert _top_names(window.category_tree) == ["Bank"]


# Icons and the system color scheme


class _FakeHints:
    """Stand-in for QStyleHints whose color scheme the test can change."""

    def __init__(self, scheme: Qt.ColorScheme) -> None:
        self.scheme = scheme

    def colorScheme(self) -> Qt.ColorScheme:
        return self.scheme


def _icon_colors(qicon) -> set[int]:
    image = qicon.pixmap(48, 48).toImage()
    return {
        image.pixel(x, y) & 0xFFFFFF
        for x in range(image.width())
        for y in range(image.height())
        if image.pixel(x, y) >> 24 == 0xFF
    }


def test_icons_are_redrawn_when_the_scheme_changes(
    service, make_window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    hints = _FakeHints(Qt.ColorScheme.Light)
    monkeypatch.setattr(
        QGuiApplication, "styleHints", lambda *_args, **_kwargs: hints
    )
    window = make_window()
    before = _icon_colors(_find(window.category_tree, "Bank").icon(0))
    hints.scheme = Qt.ColorScheme.Dark
    theme.theme.refresh()
    after = _icon_colors(_find(window.category_tree, "Bank").icon(0))
    expected = QColor(theme.colors(Qt.ColorScheme.Dark)["icon"]).rgb()
    assert before != after
    assert expected & 0xFFFFFF in after


def test_there_is_no_palette_button(window):
    assert not hasattr(window, "palette_button")


# Toolbar


def _toolbar_labels(window) -> list[str]:
    """Return the toolbar in order: action texts and the spacer."""
    labels = []
    for action in window.toolbar.actions():
        widget = window.toolbar.widgetForAction(action)
        if widget is not None and widget.objectName() == "spacer":
            labels.append("spacer")
        else:
            labels.append(action.text())
    return labels


def test_toolbar_is_icon_only(window):
    assert window.toolbar.toolButtonStyle() == (
        Qt.ToolButtonStyle.ToolButtonIconOnly
    )


def test_toolbar_icons_are_18_by_18(window):
    assert window.toolbar.iconSize() == QSize(18, 18)


def test_toolbar_actions_have_an_icon_and_a_tooltip(window):
    for action in window.toolbar.actions():
        if action.text():
            assert not action.icon().isNull(), action.text()
            assert action.toolTip() == action.text()


def test_toolbar_order_puts_new_buttons_left_and_the_rest_right(window):
    assert _toolbar_labels(window) == [
        "New category",
        "New credential",
        "spacer",
        "Trash",
        "Lock",
    ]


def test_toolbar_has_no_master_password_button(window):
    """The master password is changed from the Preferences window."""
    texts = [action.text() for action in window.toolbar.actions()]
    assert "Change master password" not in texts
    assert not hasattr(window, "password_action")


@pytest.mark.parametrize(
    ("action_name", "icon_name"),
    [
        ("new_category_action", "folder-plus"),
        ("new_credential_action", "user-round-plus"),
        ("lock_action", "lock"),
    ],
)
def test_toolbar_buttons_draw_their_icons(window, action_name, icon_name):
    action = getattr(window, action_name)
    expected = icon(icon_name, "#ffffff").pixmap(48, 48).toImage()
    assert action.icon().pixmap(48, 48).toImage() == expected


@pytest.mark.parametrize(
    ("action_name", "tooltip"),
    [
        ("new_category_action", "New category"),
        ("new_credential_action", "New credential"),
        ("lock_action", "Lock"),
    ],
)
def test_toolbar_tooltips_show_the_names(window, action_name, tooltip):
    assert getattr(window, action_name).toolTip() == tooltip


def test_toolbar_buttons_have_the_same_height(window):
    window.show()
    buttons = {
        "New category": window.toolbar.widgetForAction(
            window.new_category_action
        ),
        "New credential": window.toolbar.widgetForAction(
            window.new_credential_action
        ),
        "Lock": window.toolbar.widgetForAction(window.lock_action),
    }
    heights = {name: button.height() for name, button in buttons.items()}
    assert len(set(heights.values())) == 1, heights


def test_toolbar_buttons_are_visible_on_screen(window):
    window.show()
    for action in (window.lock_action, window.new_category_action):
        assert window.toolbar.widgetForAction(action).isVisible()


# Open URL in the credential menu


@pytest.mark.parametrize(
    ("url", "enabled"),
    [
        ("", False),
        ("https://", False),
        ("ftp://example.com", False),
        ("javascript:alert(1)", False),
        ("C:\\Windows\\System32\\calc.exe", False),
        ("example.com", True),
        ("https://example.com/login", True),
    ],
)
def test_open_url_menu_item_needs_a_valid_address(
    service, make_window, menus, url, enabled
):
    window = _credential_window(service, make_window, url=url)
    _right_click(
        window.credential_list, window.credential_list.topLevelItem(0)
    )
    open_url = next(
        action for action in menus[-1].actions() if action.text() == "Open URL"
    )
    assert open_url.isEnabled() is enabled


def test_open_url_menu_item_opens_a_valid_address(
    service, make_window, menus, opened_urls
):
    window = _credential_window(
        service, make_window, url="https://example.com/login"
    )
    _right_click(
        window.credential_list, window.credential_list.topLevelItem(0)
    )
    open_url = next(
        action for action in menus[-1].actions() if action.text() == "Open URL"
    )
    open_url.trigger()
    assert opened_urls == ["https://example.com/login"]


# Saving shows a notice while the change is written


def _notices(window: MainWindow) -> list[BusyNotice]:
    return window.findChildren(BusyNotice)


def test_saving_shows_a_notice_while_the_credential_is_written(
    service, make_window, monkeypatch
):
    window = _credential_window(service, make_window)
    seen = []
    original = service.save_credential

    def spy(credential):
        shown = [notice for notice in _notices(window) if notice.isVisible()]
        seen.append([notice.message.text() for notice in shown])
        return original(credential)

    monkeypatch.setattr(service, "save_credential", spy)
    _dialog(
        monkeypatch,
        CredentialDialog,
        change=lambda dialog: dialog.name.setText("Mail 2"),
    )
    window.edit_credential()
    assert seen == [["Saving…"]]
    assert service.credentials(window.current_category().id)[0].name == (
        "Mail 2"
    )


def test_the_saving_notice_is_removed_after_the_save(
    qtbot, service, make_window, monkeypatch
):
    window = _credential_window(service, make_window)
    _dialog(
        monkeypatch,
        CredentialDialog,
        change=lambda dialog: dialog.name.setText("Mail 2"),
    )
    window.edit_credential()
    assert all(not notice.isVisible() for notice in _notices(window))
    # The notice is deleted later, by the event loop, so wait for it.
    qtbot.waitUntil(lambda: not _notices(window), timeout=5000)


def test_the_saving_notice_is_removed_when_the_save_fails(
    service, make_window, monkeypatch, messages
):
    window = _credential_window(service, make_window)

    def broken(credential):
        raise VaultError("the disk is full")

    monkeypatch.setattr(service, "save_credential", broken)
    _dialog(
        monkeypatch,
        CredentialDialog,
        change=lambda dialog: dialog.name.setText("Mail 2"),
    )
    window.edit_credential()
    assert len(messages["warning"]) == 1
    assert all(not notice.isVisible() for notice in _notices(window))


def test_the_saving_notice_is_centered_on_the_window(
    service, make_window, monkeypatch
):
    window = _credential_window(service, make_window)
    centers = []
    original = service.save_credential

    def spy(credential):
        for notice in _notices(window):
            if notice.isVisible():
                centers.append(
                    (
                        notice.geometry().center(),
                        window.geometry().center(),
                    )
                )
        return original(credential)

    monkeypatch.setattr(service, "save_credential", spy)
    _dialog(
        monkeypatch,
        CredentialDialog,
        change=lambda dialog: dialog.name.setText("Mail 2"),
    )
    window.edit_credential()
    assert len(centers) == 1
    notice_center, window_center = centers[0]
    assert abs(notice_center.x() - window_center.x()) <= 2
    assert abs(notice_center.y() - window_center.y()) <= 2
