"""Tests of the selection, the bold items and the Enter key of the window."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QTreeWidget, QTreeWidgetItem

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.theme import style_sheet
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
ICON = ICON_NAMES[0]
NAME = 0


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
def service(tmp_path: Path, kdf) -> Iterator[VaultService]:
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


@pytest.fixture
def vault(service) -> dict[str, object]:
    """Two root categories, one of them with a subcategory."""
    bank = service.add_category("Bank", ICON)
    personal = service.add_category("Personal", ICON)
    travel = service.add_category("Travel", ICON, personal.id)
    _add_credential(service, bank, "Zeta bank")
    _add_credential(service, bank, "Alpha bank")
    _add_credential(service, travel, "Air miles")
    return {"bank": bank, "personal": personal, "travel": travel}


def _add_credential(service, category, name: str):
    return service.add_credential(
        category.id,
        name,
        ICON,
        password="pw-" + name,
        username="user",
        url="",
        description="",
    )


def _all_items(tree: QTreeWidget) -> Iterator[QTreeWidgetItem]:
    stack = [tree.topLevelItem(i) for i in range(tree.topLevelItemCount())]
    while stack:
        item = stack.pop()
        stack.extend(item.child(i) for i in range(item.childCount()))
        yield item


def _find(tree: QTreeWidget, name: str) -> QTreeWidgetItem:
    for item in _all_items(tree):
        if item.text(NAME) == name:
            return item
    raise AssertionError(f"no item named {name}")


def _select(window, name: str) -> None:
    window.category_tree.setCurrentItem(_find(window.category_tree, name))


def _selected(tree: QTreeWidget) -> list[str]:
    return [item.text(NAME) for item in tree.selectedItems()]


def _total_selected(window) -> int:
    return len(window.category_tree.selectedItems()) + len(
        window.credential_list.selectedItems()
    )


def _is_bold(tree: QTreeWidget, item: QTreeWidgetItem) -> bool:
    return all(item.font(c).bold() for c in range(tree.columnCount()))


def _bold_names(tree: QTreeWidget) -> list[str]:
    return [
        item.text(NAME) for item in _all_items(tree) if _is_bold(tree, item)
    ]


def _tab(window, key: Qt.Key = Qt.Key.Key_Tab) -> None:
    QTest.keyClick(QApplication.focusWidget(), key)


def _click(tree: QTreeWidget, item: QTreeWidgetItem) -> None:
    point = tree.visualItemRect(item).center()
    QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=point)


def _double_click(tree: QTreeWidget, item: QTreeWidgetItem) -> None:
    """Emit the double click of an item.

    Synthetic double-click events are not turned into ``itemDoubleClicked``
    by the offscreen platform, so the signal is emitted directly.
    """
    tree.itemDoubleClicked.emit(item, 0)


def _record_edits(window, monkeypatch) -> list[str]:
    """Record the edit calls instead of opening the dialogs."""
    calls: list[str] = []
    monkeypatch.setattr(
        window, "edit_category", lambda: calls.append("category")
    )
    monkeypatch.setattr(
        window, "edit_credential", lambda: calls.append("credential")
    )
    return calls


# Only one selected item on the screen


def test_tab_moves_the_only_selection_to_the_other_list(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()

    _tab(window)

    assert QApplication.focusWidget() is window.credential_list
    assert window.category_tree.selectedItems() == []
    assert _selected(window.credential_list) == ["Alpha bank"]
    assert window.category_tree.currentItem().text(NAME) == "Bank"
    assert _total_selected(window) == 1


def test_shift_tab_moves_the_only_selection_back(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()
    _tab(window)

    _tab(window, Qt.Key.Key_Backtab)

    assert QApplication.focusWidget() is window.category_tree
    assert _selected(window.category_tree) == ["Bank"]
    assert window.credential_list.selectedItems() == []
    assert _total_selected(window) == 1


def test_the_credentials_keep_the_current_category(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()

    _tab(window)

    names = [
        window.credential_list.topLevelItem(i).text(NAME)
        for i in range(window.credential_list.topLevelItemCount())
    ]
    assert names == ["Alpha bank", "Zeta bank"]


def test_tab_into_credentials_selects_the_first_when_none_is_current(
    make_window, vault
):
    window = make_window()
    _select(window, "Bank")
    assert window.credential_list.currentItem() is None
    window.category_tree.setFocus()

    _tab(window)

    current = window.credential_list.currentItem()
    assert current is not None
    assert current.text(NAME) == "Alpha bank"
    assert window.credential_list.selectedItems() == [current]


def test_clicking_a_credential_moves_the_selection_to_it(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    zeta = _find(window.credential_list, "Zeta bank")
    _click(window.credential_list, zeta)

    assert QApplication.focusWidget() is window.credential_list
    assert _selected(window.credential_list) == ["Zeta bank"]
    assert window.category_tree.selectedItems() == []
    assert window.category_tree.currentItem().text(NAME) == "Bank"
    assert _total_selected(window) == 1


# Bold selected items


def test_the_selected_credential_is_bold_in_every_column(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()

    _tab(window)

    item = _find(window.credential_list, "Alpha bank")
    assert _is_bold(window.credential_list, item)
    assert _bold_names(window.credential_list) == ["Alpha bank"]
    assert _bold_names(window.category_tree) == []


def test_the_selected_category_is_bold_and_the_others_are_not(
    make_window, vault
):
    window = make_window()
    _select(window, "Bank")

    assert _bold_names(window.category_tree) == ["Bank"]
    assert _bold_names(window.credential_list) == []


def test_a_selected_subcategory_is_bold(make_window, vault):
    window = make_window()
    _select(window, "Travel")

    assert _bold_names(window.category_tree) == ["Travel"]


def test_bold_follows_the_selection_when_the_focus_moves(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()
    _tab(window)
    _tab(window, Qt.Key.Key_Backtab)

    assert _bold_names(window.category_tree) == ["Bank"]
    assert _bold_names(window.credential_list) == []


def test_bold_survives_a_reload(make_window, vault):
    window = make_window()
    _select(window, "Bank")

    window.reload()

    assert _bold_names(window.category_tree) == ["Bank"]


def test_bold_survives_a_search(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()
    _tab(window)

    window.search.setText("alpha")

    assert _bold_names(window.credential_list) == ["Alpha bank"]


def test_bold_survives_sorting(make_window, vault):
    window = make_window()
    _select(window, "Bank")
    window.category_tree.setFocus()
    _tab(window)

    window.credential_list.sortByColumn(NAME, Qt.SortOrder.DescendingOrder)

    assert _bold_names(window.credential_list) == ["Alpha bank"]


# Enter opens the editor


@pytest.mark.parametrize("key", [Qt.Key.Key_Return, Qt.Key.Key_Enter])
def test_enter_edits_the_current_category(
    make_window, vault, monkeypatch, key
):
    window = make_window()
    calls = _record_edits(window, monkeypatch)
    _select(window, "Bank")

    QTest.keyClick(window.category_tree, key)

    assert calls == ["category"]


@pytest.mark.parametrize("key", [Qt.Key.Key_Return, Qt.Key.Key_Enter])
def test_enter_edits_the_current_credential(
    make_window, vault, monkeypatch, key
):
    window = make_window()
    calls = _record_edits(window, monkeypatch)
    _select(window, "Bank")
    window.category_tree.setFocus()
    _tab(window)

    QTest.keyClick(window.credential_list, key)

    assert calls == ["credential"]


def test_enter_without_a_current_item_does_nothing(make_window, monkeypatch):
    window = make_window()
    calls = _record_edits(window, monkeypatch)
    window.category_tree.setFocus()

    QTest.keyClick(window.category_tree, Qt.Key.Key_Return)
    QTest.keyClick(window.credential_list, Qt.Key.Key_Return)

    assert window.current_category() is None
    assert calls == []


@pytest.mark.parametrize(
    "modifier",
    [Qt.KeyboardModifier.ControlModifier, Qt.KeyboardModifier.ShiftModifier],
)
def test_modified_enter_does_not_edit(
    make_window, vault, monkeypatch, modifier
):
    window = make_window()
    calls = _record_edits(window, monkeypatch)
    _select(window, "Bank")

    QTest.keyClick(window.category_tree, Qt.Key.Key_Return, modifier)
    window.category_tree.setFocus()
    _tab(window)
    QTest.keyClick(window.credential_list, Qt.Key.Key_Return, modifier)

    assert calls == []


def test_double_click_opens_the_category_editor_once(
    make_window, vault, monkeypatch
):
    window = make_window()
    calls = _record_edits(window, monkeypatch)

    _double_click(window.category_tree, _find(window.category_tree, "Bank"))

    assert calls == ["category"]


def test_double_click_opens_the_credential_editor_once(
    make_window, vault, monkeypatch
):
    window = make_window()
    calls = _record_edits(window, monkeypatch)
    _select(window, "Bank")

    _double_click(
        window.credential_list, _find(window.credential_list, "Zeta bank")
    )

    assert calls == ["credential"]


# No blue focus border


@pytest.mark.parametrize("scheme", [Qt.ColorScheme.Light, Qt.ColorScheme.Dark])
def test_the_style_sheet_has_no_focus_border_on_the_lists(scheme):
    sheet = style_sheet(scheme)

    assert "QTreeWidget" in sheet
    assert "QTreeWidget:focus" not in sheet


# First category on show


def test_the_first_category_is_selected_and_bold_on_show(make_window, vault):
    window = make_window()

    assert _selected(window.category_tree) == ["Bank"]
    assert _bold_names(window.category_tree) == ["Bank"]
    assert _total_selected(window) == 1


def test_showing_again_selects_the_first_category_when_none_is(
    qtbot, make_window, vault
):
    window = make_window()
    window.hide()
    window.category_tree.clearSelection()
    assert window.category_tree.selectedItems() == []

    window.show()
    qtbot.waitExposed(window)

    first = window.category_tree.topLevelItem(0).text(NAME)
    assert first == "Bank"
    assert _selected(window.category_tree) == [first]
    assert _bold_names(window.category_tree) == [first]
