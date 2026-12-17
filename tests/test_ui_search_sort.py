"""Tests of the search, the sorting and the order of the main window."""

from dataclasses import replace
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService, sort_key
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
ICON = ICON_NAMES[0]
# Columns of the credential list: Name, Credential structure, User name, URL,
# Category (the last one is shown only while searching).
CATEGORY_COLUMN = 4
NAME, USER, URL = 0, 2, 3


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
        # Keys and focus only reach an active window.
        qtbot.waitUntil(window.isActiveWindow, timeout=2000)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


def _add_credential(service, category, name, **fields):
    values = {"username": "user", "url": "", "description": ""}
    values.update(fields)
    return service.add_credential(
        category.id, name, ICON, password="pw-" + name, **values
    )


def _names(window) -> list[str]:
    tree = window.credential_list
    return [
        tree.topLevelItem(i).text(NAME)
        for i in range(tree.topLevelItemCount())
    ]


def _column(window, column: int) -> list[str]:
    tree = window.credential_list
    return [
        tree.topLevelItem(i).text(column)
        for i in range(tree.topLevelItemCount())
    ]


def _roots(window) -> list[str]:
    tree = window.category_tree
    return [
        tree.topLevelItem(i).text(0) for i in range(tree.topLevelItemCount())
    ]


def _children(window, parent: str) -> list[str]:
    tree = window.category_tree
    for index in range(tree.topLevelItemCount()):
        item = tree.topLevelItem(index)
        if item.text(0) == parent:
            return [item.child(i).text(0) for i in range(item.childCount())]
    raise AssertionError(f"no category {parent}")


def _select(window, name: str) -> None:
    tree = window.category_tree
    item = next(
        tree.topLevelItem(i)
        for i in range(tree.topLevelItemCount())
        if tree.topLevelItem(i).text(0) == name
    )
    tree.setCurrentItem(item)


@pytest.fixture
def vault(service):
    """Two root categories, one of them with a subcategory."""
    bank = service.add_category("Bank", ICON)
    personal = service.add_category("Personal", ICON)
    travel = service.add_category("Travel", ICON, personal.id)
    _add_credential(
        service,
        bank,
        "Banco Inter",
        description="Conta corrente",
        url="https://inter.example.com",
        username="ana.silva",
    )
    _add_credential(service, bank, "Zeta bank", username="zed")
    _add_credential(
        service,
        travel,
        "Émile Air",
        description="milhas aéreas",
        url="https://airline.example",
        username="emile",
    )
    _add_credential(service, personal, "Netflix", username="ana")
    return {"bank": bank, "personal": personal, "travel": travel}


# Search


def test_search_matches_the_name_without_case(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("BANCO")

    assert _names(window) == ["Banco Inter"]


def test_search_matches_the_description(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("conta corrente")

    assert _names(window) == ["Banco Inter"]


def test_search_matches_the_url(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("inter.example")

    assert _names(window) == ["Banco Inter"]


def test_search_matches_the_user_name(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("ANA.SILVA")

    assert _names(window) == ["Banco Inter"]


def test_search_ignores_accents_in_both_directions(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("emile")
    assert _names(window) == ["Émile Air"]

    window.search.setText("Émile")
    assert _names(window) == ["Émile Air"]

    window.search.setText("aereas")
    assert _names(window) == ["Émile Air"]


def test_search_never_matches_the_password(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("pw-Banco")

    assert _names(window) == []


def test_search_finds_credentials_of_every_category(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("ana")

    assert sorted(_names(window)) == ["Banco Inter", "Netflix"]


def test_search_shows_the_category_path_of_each_match(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("milhas")

    assert _names(window) == ["Émile Air"]
    assert _column(window, CATEGORY_COLUMN) == ["Personal / Travel"]
    assert not window.credential_list.isColumnHidden(CATEGORY_COLUMN)


def test_category_column_is_hidden_when_not_searching(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    assert window.credential_list.isColumnHidden(CATEGORY_COLUMN)

    window.search.setText("ana")
    assert not window.credential_list.isColumnHidden(CATEGORY_COLUMN)


def test_clearing_the_search_returns_to_the_selected_category(
    make_window, vault
):
    window = make_window()
    _select(window, "Bank")
    window.search.setText("ana")

    window.search.clear()

    assert _names(window) == ["Banco Inter", "Zeta bank"]
    assert window.credential_list.isColumnHidden(CATEGORY_COLUMN)


def test_a_search_without_matches_shows_no_credential(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.search.setText("nada disso")

    assert _names(window) == []


# Sorting by any column


COLUMNS = [NAME, USER, URL]


@pytest.mark.parametrize("column", COLUMNS)
def test_credentials_sort_ascending_by_each_column(
    make_window, service, column
):
    category = service.add_category("Sorted", ICON)
    _add_credential(service, category, "delta", username="b", url="x.com")
    _add_credential(service, category, "Alpha", username="c", url="a.com")
    _add_credential(service, category, "charlie", username="a", url="m.com")
    window = make_window()
    _select(window, "Sorted")

    window.credential_list.sortByColumn(column, Qt.SortOrder.AscendingOrder)

    values = _column(window, column)
    assert values == sorted(values, key=sort_key)


@pytest.mark.parametrize("column", COLUMNS)
def test_credentials_sort_descending_by_each_column(
    make_window, service, column
):
    category = service.add_category("Sorted", ICON)
    _add_credential(service, category, "delta", username="b", url="x.com")
    _add_credential(service, category, "Alpha", username="c", url="a.com")
    _add_credential(service, category, "charlie", username="a", url="m.com")
    window = make_window()
    _select(window, "Sorted")

    window.credential_list.sortByColumn(column, Qt.SortOrder.DescendingOrder)

    values = _column(window, column)
    assert values == sorted(values, key=sort_key, reverse=True)


def test_credentials_are_ascending_by_name_by_default(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    assert _names(window) == ["Banco Inter", "Zeta bank"]


def test_sort_ignores_accents_and_case(make_window, service):
    category = service.add_category("Accents", ICON)
    _add_credential(service, category, "Zeta")
    _add_credential(service, category, "Émile")
    _add_credential(service, category, "alpha")
    window = make_window()
    _select(window, "Accents")

    window.credential_list.sortByColumn(NAME, Qt.SortOrder.AscendingOrder)

    assert _names(window) == ["alpha", "Émile", "Zeta"]


def test_categories_sort_ignoring_accents_and_case(make_window, service):
    service.add_category("Zeta", ICON)
    service.add_category("Émile", ICON)
    service.add_category("alpha", ICON)
    window = make_window()

    assert _roots(window) == ["alpha", "Émile", "Zeta"]


# Categories and subcategories stay ascending


def test_subcategories_are_ascending(make_window, service):
    parent = service.add_category("Parent", ICON)
    service.add_category("Yankee", ICON, parent.id)
    service.add_category("bravo", ICON, parent.id)
    window = make_window()

    assert _children(window, "Parent") == ["bravo", "Yankee"]


def test_new_categories_keep_the_order_after_reload(make_window, service):
    service.add_category("Mango", ICON)
    window = make_window()

    service.add_category("apple", ICON)
    service.add_category("Banana", ICON)
    window.reload()

    assert _roots(window) == ["apple", "Banana", "Mango"]


def test_renamed_categories_keep_the_order_after_reload(make_window, service):
    apple = service.add_category("apple", ICON)
    service.add_category("Mango", ICON)
    window = make_window()

    service.save_category(replace(apple, name="Zucchini"))
    window.reload()

    assert _roots(window) == ["Mango", "Zucchini"]


def test_renamed_subcategories_keep_the_order_after_reload(
    make_window, service
):
    parent = service.add_category("Parent", ICON)
    first = service.add_category("Alpha", ICON, parent.id)
    service.add_category("Charlie", ICON, parent.id)
    window = make_window()

    service.save_category(replace(first, name="Delta"))
    window.reload()

    assert _children(window, "Parent") == ["Charlie", "Delta"]


# First category selected


def test_the_first_category_is_selected_on_open(make_window, service):
    service.add_category("Zeta", ICON)
    service.add_category("alpha", ICON)

    window = make_window()

    assert window.current_category().name == "alpha"
    assert window.category_tree.currentItem().text(0) == "alpha"


def test_the_first_category_is_selected_again_after_reload(
    make_window, service
):
    service.add_category("Zeta", ICON)
    service.add_category("alpha", ICON)
    window = make_window()

    window.reload()

    assert window.category_tree.currentItem().text(0) == "alpha"


def test_a_vault_with_no_category_selects_nothing(make_window):
    window = make_window()

    assert window.current_category() is None


# Tab between the two lists


def test_tab_alternates_between_the_two_lists_only(
    make_window, service, vault
):
    window = make_window()
    _select(window, "Bank")
    seen = []
    for _ in range(3):
        QTest.keyClick(QApplication.focusWidget(), Qt.Key.Key_Tab)
        seen.append(QApplication.focusWidget())

    assert seen == [
        window.credential_list,
        window.category_tree,
        window.credential_list,
    ]


def test_shift_tab_alternates_between_the_two_lists(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()

    QTest.keyClick(window.category_tree, Qt.Key.Key_Backtab)

    assert QApplication.focusWidget() is window.credential_list
    QTest.keyClick(window.credential_list, Qt.Key.Key_Backtab)
    assert QApplication.focusWidget() is window.category_tree


def test_tab_never_reaches_the_search_or_the_toolbar(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()
    reached = set()
    for _ in range(4):
        QTest.keyClick(QApplication.focusWidget(), Qt.Key.Key_Tab)
        reached.add(QApplication.focusWidget())

    assert window.search not in reached
    assert reached == {window.category_tree, window.credential_list}


def test_tab_into_an_empty_list_selects_nothing_extra(make_window, service):
    service.add_category("Empty", ICON)
    window = make_window()
    window.category_tree.setFocus()

    QTest.keyClick(window.category_tree, Qt.Key.Key_Tab)

    assert QApplication.focusWidget() is window.credential_list
    assert window.credential_list.currentItem() is None
