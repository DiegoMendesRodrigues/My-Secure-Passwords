"""Tests of the trash and the expiry time in the windows and dialogs.

No dialog is shown modally: the message boxes and the trash window are
replaced by recorders, and the windows are built but never executed.
"""

import dataclasses
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from PySide6.QtCore import QDate, QDateTime, Qt, QTime
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (
    QDialog,
    QMessageBox,
    QStyle,
    QStyleOptionViewItem,
)

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models import entities
from my_secure_passwords.models.entities import (
    Credential,
    format_time,
    parse_time,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import theme
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views import main_window, trash_dialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.trash_dialog import TrashDialog
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
ICON = ICON_NAMES[0]
PAST = "2020-01-01T00:00:00+00:00"
FUTURE = "2099-01-01T00:00:00+00:00"
CATEGORY_NOT_EMPTY = (
    "Only an empty category can be deleted. Remove its credentials "
    "and subcategories first."
)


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
    """Return a factory of shown windows over one vault."""
    created = []

    def build() -> MainWindow:
        window = MainWindow(
            Session(service), SecretClipboard(clipboard=_FakeBoard())
        )
        qtbot.addWidget(window)
        window.show()
        qtbot.waitExposed(window)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


@pytest.fixture
def messages(monkeypatch):
    """Record the message boxes of the main window and answer ``answer``."""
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
def trash_messages(monkeypatch):
    """Record the questions of the trash window and answer ``answer``."""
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

    monkeypatch.setattr(trash_dialog, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def clock(monkeypatch):
    """Freeze the clock that tells whether a credential has expired."""
    state = {"now": datetime(2029, 12, 31, tzinfo=UTC)}

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return state["now"]

    monkeypatch.setattr(entities, "datetime", FrozenDatetime)
    return state


def _top_names(tree) -> list[str]:
    return [
        tree.topLevelItem(row).text(0)
        for row in range(tree.topLevelItemCount())
    ]


def _credential_rows(window: MainWindow) -> dict:
    """Return the rows of the credential list by their name."""
    tree = window.credential_list
    return {
        tree.topLevelItem(row).text(0): tree.topLevelItem(row)
        for row in range(tree.topLevelItemCount())
    }


def _select_top(tree, name: str) -> None:
    for row in range(tree.topLevelItemCount()):
        item = tree.topLevelItem(row)
        if item.text(0) == name:
            tree.setCurrentItem(item)
            return
    raise AssertionError(f"no row named {name}")


def _add(service, category_id, name: str, expires_at: str = "") -> None:
    created = service.add_credential(
        category_id, name, ICON, username="ann", password="pw-" + name
    )
    if expires_at:
        service.save_credential(
            dataclasses.replace(created, expires_at=expires_at)
        )


# Expiry in the credential dialog


@pytest.fixture
def make_dialog(qtbot, service):
    """Return a factory of credential dialogs for one category."""
    category = service.add_category("Bank", ICON)

    def build(expires_at: str = "") -> CredentialDialog:
        credential = Credential(
            id=uuid.uuid4(),
            category_id=category.id,
            name="Main",
            icon=ICON,
            username="ann",
            password="pw-main",
            expires_at=expires_at,
        )
        dialog = CredentialDialog(credential, [(category.id, "Bank")])
        qtbot.addWidget(dialog)
        return dialog

    return build


def test_expiry_is_off_by_default(make_dialog):
    dialog = make_dialog()
    assert not dialog.expires.isChecked()
    assert not dialog.expires_at.isEnabled()
    assert dialog.result_credential().expires_at == ""


def test_unchecked_expiry_is_saved_as_empty(make_dialog):
    dialog = make_dialog()
    dialog.expires.setChecked(True)
    dialog.expires.setChecked(False)
    assert dialog.result_credential().expires_at == ""


def test_checked_expiry_is_saved_in_utc(make_dialog):
    dialog = make_dialog()
    dialog.expires.setChecked(True)
    dialog.expires_at.setDateTime(QDateTime(QDate(2031, 3, 4), QTime(10, 30)))

    saved = dialog.result_credential().expires_at

    expected = datetime(2031, 3, 4, 10, 30).astimezone().astimezone(UTC)
    assert saved.endswith("+00:00")
    assert parse_time(saved) == expected.replace(second=0, microsecond=0)
    assert saved == format_time(expected)


def test_dialog_opens_with_the_existing_expiry_checked(make_dialog):
    moment = datetime(2031, 3, 4, 10, 30, tzinfo=UTC)
    dialog = make_dialog(format_time(moment))

    assert dialog.expires.isChecked()
    assert dialog.expires_at.isEnabled()
    shown = dialog.expires_at.dateTime().toPython()
    assert shown == moment.astimezone().replace(tzinfo=None)
    assert dialog.result_credential().expires_at == format_time(moment)


def test_existing_expiry_can_be_removed(make_dialog):
    dialog = make_dialog(format_time(datetime(2031, 3, 4, tzinfo=UTC)))
    dialog.expires.setChecked(False)
    assert dialog.result_credential().expires_at == ""


# Expiry in the main window


def test_expired_credential_is_painted_red_in_every_column(
    service, make_window
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Old login", PAST)
    window = make_window()
    row = _credential_rows(window)["Old login"]
    danger = QColor(theme.colors()["danger"])

    for column in range(window.credential_list.columnCount()):
        assert row.foreground(column).color() == danger


def test_other_credentials_keep_the_default_color(service, make_window):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Fresh login", FUTURE)
    _add(service, bank.id, "Plain login")
    window = make_window()
    rows = _credential_rows(window)

    for name in ("Fresh login", "Plain login"):
        for column in range(window.credential_list.columnCount()):
            assert rows[name].foreground(column).style() == (
                Qt.BrushStyle.NoBrush
            )


def test_refresh_expiry_paints_a_credential_that_expires_later(
    service, make_window, clock
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Soon", "2030-01-01T00:00:00+00:00")
    window = make_window()
    row = _credential_rows(window)["Soon"]
    assert row.foreground(0).style() == Qt.BrushStyle.NoBrush

    clock["now"] = datetime(2030, 1, 2, tzinfo=UTC)
    window.refresh_expiry()

    assert row.foreground(0).color() == QColor(theme.colors()["danger"])


def test_refresh_expiry_clears_a_credential_that_is_not_expired(
    service, make_window, clock
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Soon", "2030-01-01T00:00:00+00:00")
    clock["now"] = datetime(2030, 1, 2, tzinfo=UTC)
    window = make_window()
    row = _credential_rows(window)["Soon"]
    assert row.foreground(0).color() == QColor(theme.colors()["danger"])

    clock["now"] = datetime(2029, 6, 1, tzinfo=UTC)
    window.refresh_expiry()

    assert row.foreground(0).style() == Qt.BrushStyle.NoBrush


def test_saving_an_expired_credential_paints_it_red(
    service, make_window, monkeypatch
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Login")
    window = make_window()
    _select_top(window.category_tree, "Bank")
    _select_top(window.credential_list, "Login")

    def expire(dialog):
        dialog.expires.setChecked(True)
        dialog.expires_at.setDateTime(
            QDateTime(QDate(2020, 1, 1), QTime(0, 0))
        )

    captured = []

    def fake_exec(self, *args, **kwargs):
        captured.append(self)
        expire(self)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(CredentialDialog, "exec", fake_exec)
    window.edit_credential()

    assert captured
    row = _credential_rows(window)["Login"]
    assert row.foreground(0).color() == QColor(theme.colors()["danger"])


def test_list_load_paints_expired_credentials_red(service, make_window):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Old login", PAST)
    _add(service, bank.id, "Fresh login", FUTURE)
    _add(service, bank.id, "Plain login")
    window = make_window()
    _select_top(window.category_tree, "Bank")
    rows = _credential_rows(window)
    danger = QColor(theme.colors()["danger"])

    assert rows["Old login"].foreground(0).color() == danger
    assert rows["Fresh login"].foreground(0).style() == Qt.BrushStyle.NoBrush
    assert rows["Plain login"].foreground(0).style() == Qt.BrushStyle.NoBrush


def test_search_load_paints_expired_credentials_red(service, make_window):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Old login", PAST)
    _add(service, bank.id, "Plain login")
    window = make_window()
    window.search.setText("login")
    rows = _credential_rows(window)

    assert rows["Old login"].foreground(0).color() == QColor(
        theme.colors()["danger"]
    )
    assert rows["Plain login"].foreground(0).style() == Qt.BrushStyle.NoBrush


def test_expiry_timer_is_active_every_30_seconds(make_window):
    window = make_window()

    assert window._expiry_timer.isActive()
    assert window._expiry_timer.interval() == 30_000


def test_timer_timeout_repaints_a_credential_that_expired(
    service, make_window, clock
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Soon", "2030-01-01T00:00:00+00:00")
    window = make_window()
    row = _credential_rows(window)["Soon"]
    assert row.foreground(0).style() == Qt.BrushStyle.NoBrush

    clock["now"] = datetime(2030, 1, 2, tzinfo=UTC)
    window._expiry_timer.timeout.emit()

    assert row.foreground(0).color() == QColor(theme.colors()["danger"])


def _highlighted_text(window: MainWindow, row) -> QColor:
    """Return the highlighted text color the delegate gives a selected row."""
    tree = window.credential_list
    tree.setCurrentItem(row)
    option = QStyleOptionViewItem()
    option.state |= QStyle.StateFlag.State_Selected
    index = tree.indexFromItem(row, 0)
    tree.itemDelegate().initStyleOption(option, index)
    return option.palette.color(
        QPalette.ColorGroup.Active, QPalette.ColorRole.HighlightedText
    )


def test_selected_expired_credential_has_red_highlighted_text(
    service, make_window
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Old login", PAST)
    window = make_window()
    _select_top(window.category_tree, "Bank")
    row = _credential_rows(window)["Old login"]

    color = _highlighted_text(window, row)

    assert color == QColor(theme.colors()["danger"])


def test_selected_regular_credential_has_fg_highlighted_text(
    service, make_window
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Plain login")
    window = make_window()
    _select_top(window.category_tree, "Bank")
    row = _credential_rows(window)["Plain login"]

    color = _highlighted_text(window, row)

    assert color == QColor(theme.colors()["fg"])


# Deleting moves to the trash


def test_delete_category_moves_it_to_the_trash(service, make_window, messages):
    service.add_category("Bank", ICON)
    window = make_window()
    _select_top(window.category_tree, "Bank")

    window.delete_category()

    assert messages["question"] == ['Move "Bank" to the trash?']
    assert _top_names(window.category_tree) == []
    assert service.categories() == []
    assert [item.name for item in service.trash()[0]] == ["Bank"]


def test_refused_trash_of_a_category_keeps_it(service, make_window, messages):
    service.add_category("Bank", ICON)
    window = make_window()
    _select_top(window.category_tree, "Bank")
    messages["answer"] = QMessageBox.StandardButton.No

    window.delete_category()

    assert _top_names(window.category_tree) == ["Bank"]
    assert service.trash() == ([], [])


def test_category_with_credentials_is_not_trashed(
    service, make_window, messages
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Mail")
    window = make_window()
    _select_top(window.category_tree, "Bank")

    window.delete_category()

    assert messages["warning"] == [CATEGORY_NOT_EMPTY]
    assert _top_names(window.category_tree) == ["Bank"]
    assert service.trash() == ([], [])


def test_delete_credential_moves_it_to_the_trash(
    service, make_window, messages
):
    bank = service.add_category("Bank", ICON)
    _add(service, bank.id, "Mail")
    window = make_window()
    window.credential_list.setCurrentItem(_credential_rows(window)["Mail"])

    window.delete_credential()

    assert messages["question"] == ['Move "Mail" to the trash?']
    assert service.credentials(bank.id) == []
    assert [item.name for item in service.trash()[1]] == ["Mail"]


# Opening the trash


@pytest.fixture
def opened_trash(monkeypatch):
    """Record the trash windows instead of running them."""
    opened = []

    class RecordingTrash(TrashDialog):
        def exec(self, *args, **kwargs):
            opened.append(self)
            return 0

    monkeypatch.setattr(main_window, "TrashDialog", RecordingTrash)
    return opened


def test_file_menu_trash_opens_the_trash(make_window, opened_trash):
    window = make_window()

    window.trash_action.trigger()

    assert len(opened_trash) == 1
    assert window.trash_action.text() == "Trash…"


def test_toolbar_trash_button_opens_the_trash(make_window, opened_trash):
    window = make_window()

    window.trash_button_action.trigger()

    assert len(opened_trash) == 1
    assert window.trash_button_action.text() == "Trash"


# The trash window


@pytest.fixture
def filled(service):
    """Return a vault whose trash holds Bank, Shop and Mail.

    Bank is a category that was trashed after its credential Mail, so
    restoring Mail brings Bank back. Shop is an empty category.
    """
    bank = service.add_category("Bank", ICON)
    mail = service.add_credential(bank.id, "Mail", ICON, password="pw")
    service.trash_credential(mail)
    service.trash_category(bank)
    service.add_category("Shop", ICON)
    shop = service.categories()[0]
    service.trash_category(shop)
    return service


@pytest.fixture
def make_trash(qtbot, filled):
    """Return a factory of trash windows, with a change recorder."""
    changes = []

    def build() -> TrashDialog:
        dialog = TrashDialog(filled, on_change=lambda: changes.append(1))
        qtbot.addWidget(dialog)
        return dialog

    build.changes = changes
    return build


def _names_of_tree(tree) -> list[str]:
    return [
        tree.topLevelItem(row).text(0)
        for row in range(tree.topLevelItemCount())
    ]


def test_trash_window_lists_categories_then_credentials(make_trash):
    dialog = make_trash()

    assert _names_of_tree(dialog.tree) == ["Bank", "Shop", "Mail"]
    kinds = [
        dialog.tree.topLevelItem(row).text(1)
        for row in range(dialog.tree.topLevelItemCount())
    ]
    assert kinds == ["Category", "Category", "Credential"]


def test_trash_window_buttons_follow_the_selection(make_trash):
    dialog = make_trash()
    assert not dialog.restore_button.isEnabled()
    assert not dialog.delete_button.isEnabled()
    assert dialog.empty_button.isEnabled()

    dialog.tree.topLevelItem(1).setSelected(True)
    assert dialog.restore_button.isEnabled()
    assert dialog.delete_button.isEnabled()

    dialog.tree.clearSelection()
    assert not dialog.restore_button.isEnabled()
    assert not dialog.delete_button.isEnabled()


def test_empty_trash_button_is_off_without_items(qtbot, tmp_path, kdf):
    repository = SqliteRepository.create(tmp_path / "empty.msp")
    try:
        empty = VaultService.create(repository, PASSWORD, kdf)
        dialog = TrashDialog(empty)
        qtbot.addWidget(dialog)
        assert not dialog.empty_button.isEnabled()
        assert dialog.tree.topLevelItemCount() == 0
    finally:
        repository.close()


def test_restore_brings_back_the_selected_category(make_trash, filled):
    dialog = make_trash()
    dialog.tree.clearSelection()
    dialog.tree.topLevelItem(1).setSelected(True)

    dialog.restore_button.click()

    assert [item.name for item in filled.categories()] == ["Shop"]
    assert _names_of_tree(dialog.tree) == ["Bank", "Mail"]
    assert make_trash.changes == [1]


def test_restore_of_a_credential_also_restores_its_category(
    make_trash, filled
):
    dialog = make_trash()
    dialog.tree.clearSelection()
    dialog.tree.topLevelItem(2).setSelected(True)

    dialog.restore_button.click()

    assert [item.name for item in filled.categories()] == ["Bank"]
    bank = filled.categories()[0]
    assert [item.name for item in filled.credentials(bank.id)] == ["Mail"]
    assert [item.name for item in filled.trash()[0]] == ["Shop"]
    assert filled.trash()[1] == []


def test_permanent_delete_asks_first_and_keeps_items_on_no(
    make_trash, filled, trash_messages
):
    dialog = make_trash()
    dialog.tree.clearSelection()
    dialog.tree.topLevelItem(1).setSelected(True)
    trash_messages["answer"] = QMessageBox.StandardButton.No

    dialog.delete_button.click()

    assert trash_messages["question"] == [
        "Delete the selected items for good? This cannot be undone."
    ]
    assert [item.name for item in filled.trash()[0]] == ["Bank", "Shop"]
    assert make_trash.changes == []


def test_permanent_delete_removes_the_selected_category(
    make_trash, filled, trash_messages
):
    dialog = make_trash()
    dialog.tree.clearSelection()
    dialog.tree.topLevelItem(1).setSelected(True)

    dialog.delete_button.click()

    assert [item.name for item in filled.trash()[0]] == ["Bank"]
    assert _names_of_tree(dialog.tree) == ["Bank", "Mail"]
    assert make_trash.changes == [1]


def test_permanent_delete_of_a_category_and_its_credential(
    make_trash, filled, trash_messages
):
    dialog = make_trash()
    dialog.tree.clearSelection()
    dialog.tree.topLevelItem(0).setSelected(True)
    dialog.tree.topLevelItem(2).setSelected(True)

    dialog.delete_button.click()

    assert [item.name for item in filled.trash()[0]] == ["Shop"]
    assert filled.trash()[1] == []
    assert filled.categories(include_deleted=True)[0].name == "Shop"


def test_empty_trash_after_confirmation(make_trash, filled, trash_messages):
    dialog = make_trash()

    dialog.empty_button.click()

    assert trash_messages["question"] == [
        "Empty the trash? This cannot be undone."
    ]
    assert filled.trash() == ([], [])
    assert dialog.tree.topLevelItemCount() == 0
    assert not dialog.empty_button.isEnabled()
    assert make_trash.changes == [1]


def test_empty_trash_refused_keeps_everything(
    make_trash, filled, trash_messages
):
    dialog = make_trash()
    trash_messages["answer"] = QMessageBox.StandardButton.No

    dialog.empty_button.click()

    assert len(filled.trash()[0]) == 2
    assert len(filled.trash()[1]) == 1
    assert dialog.tree.topLevelItemCount() == 3
    assert make_trash.changes == []


def test_trash_window_buttons_have_their_names(make_trash):
    dialog = make_trash()
    assert dialog.restore_button.text() == "Restore"
    assert dialog.delete_button.text() == "Delete permanently"
    assert dialog.empty_button.text() == "Empty trash"


# Contrast of the expired color


def _luminance(hex_color: str) -> float:
    """Return the relative luminance of a color (WCAG 2.x)."""
    channels = []
    for start in (1, 3, 5):
        value = int(hex_color[start : start + 2], 16) / 255
        if value <= 0.03928:
            channels.append(value / 12.92)
        else:
            channels.append(((value + 0.055) / 1.055) ** 2.4)
    red, green, blue = channels
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    """Return the WCAG contrast ratio of two colors."""
    lighter, darker = sorted(
        (_luminance(first), _luminance(second)), reverse=True
    )
    return (lighter + 0.05) / (darker + 0.05)


@pytest.fixture
def scheme_restored():
    """Put back the color scheme that the test changes."""
    previous = theme.scheme_name()
    yield
    theme.set_scheme(previous)


@pytest.mark.parametrize("scheme_name", list(theme.SCHEMES))
@pytest.mark.parametrize("mode", [Qt.ColorScheme.Light, Qt.ColorScheme.Dark])
def test_expired_color_is_readable_on_the_credential_list(
    scheme_name, mode, scheme_restored
):
    """The list is painted with the ``field`` color of the style sheet."""
    theme.set_scheme(scheme_name)
    colors = theme.colors(mode)

    assert _contrast(colors["danger"], colors["field"]) >= 4.5


@pytest.mark.parametrize("scheme_name", list(theme.SCHEMES))
@pytest.mark.parametrize("mode", [Qt.ColorScheme.Light, Qt.ColorScheme.Dark])
def test_expired_color_is_readable_on_the_window_background(
    scheme_name, mode, scheme_restored
):
    theme.set_scheme(scheme_name)
    colors = theme.colors(mode)

    assert _contrast(colors["danger"], colors["bg"]) >= 4.5
