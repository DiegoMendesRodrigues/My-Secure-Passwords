"""Tests of the information types and credential structures in the UI."""

import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QEvent
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QDialogButtonBox,
    QLabel,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
)

from my_secure_passwords.core import structures
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
CATEGORY = uuid.UUID("6f1c2a3e-0d4b-4c1a-9e7f-2b3c4d5e6f70")
CATEGORIES = [(CATEGORY, "Wallet")]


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


def _dialog(qtbot, credential=None, **options) -> CredentialDialog:
    dialog = CredentialDialog(
        credential or _credential(), CATEGORIES, None, **options
    )
    qtbot.addWidget(dialog)
    return dialog


def _save(dialog) -> object:
    buttons = dialog.findChild(QDialogButtonBox)
    return buttons.button(QDialogButtonBox.StandardButton.Save)


def _choose_type(dialog, key: str) -> None:
    dialog.info_type.setCurrentIndex(dialog.info_type.findData(key))


def _choose_kind(dialog, kind: str) -> None:
    """Pick the information type of ``kind`` first, then its structure.

    A structure is only listed under its own type, as in the dialog.
    """
    _choose_type(dialog, structures.information_type(kind).key)
    dialog.structure.setCurrentIndex(dialog.structure.findData(kind))


def _kinds_listed(dialog) -> list[str]:
    return [
        dialog.structure.itemData(row)
        for row in range(dialog.structure.count())
    ]


def _grid_row(dialog, widget) -> int:
    """Return the grid row that a field (or its wrapper) is placed on."""
    grid = dialog._grid
    while widget is not None and grid.indexOf(widget) < 0:
        widget = widget.parentWidget()
    assert widget is not None, "the field is not in the form grid"
    row, _column, _rows, _columns = grid.getItemPosition(grid.indexOf(widget))
    return row


def _grid_column(dialog, widget) -> int:
    grid = dialog._grid
    while widget is not None and grid.indexOf(widget) < 0:
        widget = widget.parentWidget()
    assert widget is not None, "the field is not in the form grid"
    _row, column, _rows, _columns = grid.getItemPosition(grid.indexOf(widget))
    return column


# Dialog: information type and structure


def test_new_credential_defaults_to_a_web_login(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    assert dialog.current_kind() == "web_login"
    assert dialog.info_type.currentData() == "access"
    assert dialog.structure.currentData() == "web_login"


def test_information_type_and_structure_are_labelled_as_required(qtbot):
    dialog = _dialog(qtbot)
    texts = {label.text() for label in dialog.findChildren(QLabel)}
    assert "Information type *" in texts
    assert "Credential structure *" in texts


def _cell(dialog, widget) -> tuple[int, int, int, int]:
    """Return (row, column, row span, column span) of a widget in the grid."""
    grid = dialog._grid
    while widget is not None and grid.indexOf(widget) < 0:
        widget = widget.parentWidget()
    assert widget is not None, "the widget is not in the form grid"
    return grid.getItemPosition(grid.indexOf(widget))


def _label_cell(dialog, text: str) -> tuple[int, int, int, int]:
    """Return the grid cell of the label with this text."""
    label = next(
        label for label in dialog.findChildren(QLabel) if label.text() == text
    )
    return _cell(dialog, label)


def _keys_of_lines(fields) -> list[list[str]]:
    return [
        [field.key for field in line]
        for line in CredentialDialog._lines(tuple(fields))
    ]


def test_information_type_fills_the_first_line(qtbot):
    dialog = _dialog(qtbot)
    assert _cell(dialog, dialog.info_type) == (0, 1, 1, 3)
    assert _label_cell(dialog, "Information type *") == (0, 0, 1, 1)


def test_structure_fills_the_second_line(qtbot):
    dialog = _dialog(qtbot)
    assert _cell(dialog, dialog.structure) == (1, 1, 1, 3)
    assert _label_cell(dialog, "Credential structure *") == (1, 0, 1, 1)


def test_name_is_on_the_left_and_category_on_the_right_of_line_three(qtbot):
    dialog = _dialog(qtbot)
    assert _cell(dialog, dialog.name) == (2, 1, 1, 1)
    assert _label_cell(dialog, "Name *") == (2, 0, 1, 1)
    assert _cell(dialog, dialog.category) == (2, 3, 1, 1)
    assert _label_cell(dialog, "Category") == (2, 2, 1, 1)


def test_description_fills_the_fourth_line(qtbot):
    dialog = _dialog(qtbot)
    assert _cell(dialog, dialog.description) == (3, 1, 1, 3)
    assert _label_cell(dialog, "Description") == (3, 0, 1, 1)


def test_fields_of_the_structure_start_at_line_four(qtbot):
    dialog = _dialog(qtbot)
    assert _cell(dialog, dialog.url)[0] == 4


@pytest.mark.parametrize(
    "kind",
    ["web_login", "server", "ssh_key", "email_account", "router_wifi"],
)
def test_user_name_and_password_share_a_line(qtbot, kind):
    dialog = _dialog(qtbot, _credential(kind=kind))
    username = dialog._inputs["username"]
    password = dialog._inputs["password"]
    assert _grid_row(dialog, username) == _grid_row(dialog, password)
    assert _grid_column(dialog, username) == 1
    assert _grid_column(dialog, password) == 3


def test_website_takes_a_whole_line(qtbot):
    dialog = _dialog(qtbot)
    row, column, _rows, columns = _cell(dialog, dialog.url)
    assert (column, columns) == (1, 3)
    assert _grid_row(dialog, dialog.username) > row


@pytest.mark.parametrize(
    ("kind", "key"),
    [
        ("ssh_key", "private_key"),
        ("ssh_key", "public_key"),
        ("confidential", "content"),
        ("medical", "allergies"),
    ],
)
def test_multiline_field_takes_a_whole_line(qtbot, kind, key):
    dialog = _dialog(qtbot, _credential(kind=kind))
    _row, column, _rows, columns = _cell(dialog, dialog._inputs[key])
    assert (column, columns) == (1, 3)


def _field(key: str) -> structures.Field:
    """A field of a structure for the arrangement tests, by its key."""
    if key == "url":
        return structures.Field("url", "Website", structures.URL)
    if key.startswith("multi"):
        return structures.Field(key, key, structures.MULTILINE)
    return structures.Field(key, key)


@pytest.mark.parametrize(
    ("keys", "expected"),
    [
        (["url"], [["url"]]),
        (["username", "password"], [["username", "password"]]),
        (["a", "username", "password"], [["a"], ["username", "password"]]),
        (["a", "b", "c"], [["a", "b"], ["c"]]),
        (
            ["username", "password", "a", "b"],
            [["username", "password"], ["a", "b"]],
        ),
        (["a", "url", "b", "c"], [["a"], ["url"], ["b", "c"]]),
        (["a", "multi", "b"], [["a"], ["multi"], ["b"]]),
    ],
)
def test_lines_pair_fields_in_order(keys, expected):
    assert _keys_of_lines(_field(key) for key in keys) == expected


def test_lines_of_the_web_login_structure():
    fields = structures.structure("web_login").fields
    assert _keys_of_lines(fields) == [["url"], ["username", "password"]]


def test_wide_field_in_the_middle_takes_its_own_line():
    wide = structures.Field("w", "w", wide=True)
    fields = [_field("a"), wide, _field("b"), _field("c"), _field("d")]
    assert _keys_of_lines(fields) == [["a"], ["w"], ["b", "c"], ["d"]]


def test_recovery_codes_arrangement_is_unchanged():
    fields = structures.structure("recovery_codes").fields
    assert _keys_of_lines(fields) == [["service"], ["codes"]]


def test_service_of_security_questions_takes_a_whole_line(qtbot):
    dialog = _dialog(qtbot, _credential(kind="security_qa"))
    _row, column, _rows, columns = _cell(dialog, dialog._inputs["service"])
    assert (column, columns) == (1, 3)


def test_first_question_and_answer_share_a_line_below_service(qtbot):
    dialog = _dialog(qtbot, _credential(kind="security_qa"))
    service_row = _grid_row(dialog, dialog._inputs["service"])
    question_row = _grid_row(dialog, dialog._inputs["question1"])
    assert _grid_row(dialog, dialog._inputs["answer1"]) == question_row
    assert question_row > service_row


def test_information_type_and_structure_are_on_their_own_lines(qtbot):
    dialog = _dialog(qtbot)
    assert _grid_row(dialog, dialog.info_type) == 0
    assert _grid_row(dialog, dialog.structure) == 1
    assert _grid_row(dialog, dialog.name) == 2


def test_email_structures_have_an_e_mail_field(qtbot):
    dialog = _dialog(qtbot, _credential(kind="email_account"))
    labels = [label.text() for label in dialog.findChildren(QLabel)]
    assert "E-mail *" in labels
    assert "Account name" in labels


def test_ssh_key_needs_user_name_and_password_only(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "ssh_key")
    dialog.name.setText("Server")
    dialog._inputs["username"].setText("root")
    assert not _save(dialog).isEnabled()
    dialog._inputs["password"].setText("secret")
    # The private key is optional: the form can be saved without it.
    assert _save(dialog).isEnabled()
    assert dialog._inputs["private_key"].toPlainText() == ""


def test_medical_record_needs_its_date(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "medical")
    dialog.name.setText("Exam")
    dialog._inputs["patient"].setText("Ana")
    assert not _save(dialog).isEnabled()
    dialog._inputs["record_date"].setText("2026-12-17")
    assert _save(dialog).isEnabled()
    assert _grid_row(dialog, dialog._inputs["record_date"]) == _grid_row(
        dialog, dialog._inputs["patient"]
    )


def test_form_shrinks_when_a_shorter_structure_is_chosen(qtbot):
    dialog = _dialog(qtbot)
    dialog.show()
    qtbot.waitExposed(dialog)
    try:
        # Confidential information is taller (extra lines), web login is not.
        _choose_kind(dialog, "confidential")
        tall = dialog.height()
        _choose_kind(dialog, "web_login")
        assert dialog.height() < tall
    finally:
        # Close the window so it cannot cover the screen for later tests.
        dialog.close()
        # Changing the structure detaches the old fields and deletes them
        # later. Run that deletion now, or those stray windows stay on screen
        # and cover the corner that later tests use for the mouse.
        QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def test_information_type_lists_the_six_types(qtbot):
    dialog = _dialog(qtbot)
    types = [
        dialog.info_type.itemData(row)
        for row in range(dialog.info_type.count())
    ]
    assert types == [item.key for item in structures.TYPES]


def test_changing_the_type_lists_its_structures(qtbot):
    dialog = _dialog(qtbot)
    _choose_type(dialog, "financial")
    assert _kinds_listed(dialog) == [
        "card",
        "bank_account",
        "bank_branch",
        "bank_pin",
        "crypto_wallet",
    ]
    assert dialog.current_kind() == "card"


def test_changing_the_type_to_notes_selects_its_first_structure(qtbot):
    dialog = _dialog(qtbot)
    _choose_type(dialog, "notes")
    assert dialog.current_kind() == "confidential"


def test_changing_the_structure_rebuilds_the_fields(qtbot):
    dialog = _dialog(qtbot)
    _choose_kind(dialog, "card")
    assert dialog.current_kind() == "card"
    assert {"holder", "number", "expiry", "cvv", "pin"} <= set(dialog._inputs)
    assert "username" not in dialog._inputs
    assert "password" not in dialog._inputs
    assert dialog.url is None
    assert dialog.username is None
    assert dialog.password is None


def test_web_login_has_the_core_fields(qtbot):
    dialog = _dialog(qtbot)
    assert dialog.url is not None
    assert dialog.username is not None
    assert dialog.password is not None
    assert dialog.show_button is not None
    assert dialog.generate_button is not None
    assert dialog.strength is not None


def test_typed_values_are_kept_when_switching_structure(qtbot):
    dialog = _dialog(qtbot)
    dialog.username.setText("ana")
    _choose_kind(dialog, "app_password")
    assert dialog._inputs["username"].text() == "ana"
    _choose_kind(dialog, "web_login")
    assert dialog.username.text() == "ana"


def test_values_typed_in_a_structure_are_kept_in_its_result(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "card")
    dialog._inputs["holder"].setText("Ana Souza")
    _choose_kind(dialog, "bank_account")
    _choose_kind(dialog, "card")
    assert dialog._inputs["holder"].text() == "Ana Souza"


# Dialog: required fields


def test_web_login_cannot_be_saved_empty(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    assert not _save(dialog).isEnabled()


def test_web_login_needs_name_user_name_and_password(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    dialog.name.setText("Mail")
    assert not _save(dialog).isEnabled()
    dialog.username.setText("ana")
    assert not _save(dialog).isEnabled()
    dialog.password.setText("secret")
    assert _save(dialog).isEnabled()


def test_card_cannot_be_saved_until_its_required_fields_are_filled(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "card")
    dialog.name.setText("Visa")
    assert not _save(dialog).isEnabled()
    dialog._inputs["holder"].setText("Ana")
    assert not _save(dialog).isEnabled()
    dialog._inputs["number"].setText("4111111111111111")
    assert _save(dialog).isEnabled()


def test_card_needs_no_user_name_or_password(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "card")
    dialog.name.setText("Visa")
    dialog._inputs["holder"].setText("Ana")
    dialog._inputs["number"].setText("4111")
    assert _save(dialog).isEnabled()


def test_blank_required_field_cannot_be_saved(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "card")
    dialog.name.setText("Visa")
    dialog._inputs["holder"].setText("   ")
    dialog._inputs["number"].setText("4111")
    assert not _save(dialog).isEnabled()


# Dialog: result


def test_result_carries_the_kind_and_the_extra_fields(qtbot):
    dialog = _dialog(qtbot, _credential(name="", version=0))
    _choose_kind(dialog, "card")
    dialog.name.setText("Visa")
    dialog._inputs["holder"].setText("Ana Souza")
    dialog._inputs["number"].setText("4111111111111111")
    result = dialog.result_credential()
    assert result.kind == "card"
    assert result.fields == {
        "holder": "Ana Souza",
        "number": "4111111111111111",
    }
    assert result.name == "Visa"
    assert result.category_id == CATEGORY


def test_result_drops_empty_extra_fields(qtbot):
    dialog = _dialog(qtbot, _credential(name="Visa", version=0))
    _choose_kind(dialog, "card")
    dialog._inputs["holder"].setText("Ana")
    result = dialog.result_credential()
    assert result.fields == {"holder": "Ana"}


def test_result_clears_the_core_fields_a_structure_does_not_have(qtbot):
    credential = _credential(
        url="mail.example.com",
        username="ana",
        password="secret",
        kind="web_login",
    )
    dialog = _dialog(qtbot, credential)
    _choose_kind(dialog, "card")
    dialog._inputs["holder"].setText("Ana")
    dialog._inputs["number"].setText("4111")
    result = dialog.result_credential()
    assert result.url == ""
    assert result.username == ""
    assert result.password == ""
    assert result.fields == {"holder": "Ana", "number": "4111"}


def test_result_keeps_the_core_fields_of_a_web_login(qtbot):
    credential = _credential(
        url="https://mail.example.com",
        username="ana",
        password="secret",
    )
    result = _dialog(qtbot, credential).result_credential()
    assert result.kind == "web_login"
    assert result.url == "https://mail.example.com"
    assert result.username == "ana"
    assert result.password == "secret"
    assert result.fields == {}


def test_saved_extra_fields_are_shown_when_the_credential_is_opened(qtbot):
    credential = _credential(
        kind="card", fields={"holder": "Ana", "number": "4111"}
    )
    dialog = _dialog(qtbot, credential)
    assert dialog.current_kind() == "card"
    assert dialog._inputs["holder"].text() == "Ana"
    assert dialog._inputs["number"].text() == "4111"


def test_unknown_kind_opens_as_a_web_login(qtbot):
    dialog = _dialog(qtbot, _credential(kind="from_a_future_version"))
    assert dialog.current_kind() == "web_login"


# Dialog: buttons that a structure does not have


def test_structure_without_password_has_no_password_buttons(qtbot):
    dialog = _dialog(qtbot, _credential(name="Visa", version=1))
    _choose_kind(dialog, "card")
    assert dialog.password is None
    assert dialog.show_button is None
    assert dialog.generate_button is None
    assert dialog.strength is None
    assert dialog.copy_password_button is None


def test_structure_without_user_name_has_no_copy_user_button(qtbot):
    dialog = _dialog(qtbot)
    _choose_kind(dialog, "api_key")
    assert dialog.username is None
    assert dialog.copy_username_button is None


def test_structure_without_address_has_no_open_button(qtbot):
    dialog = _dialog(qtbot)
    _choose_kind(dialog, "bank_pin")
    assert dialog.url is None
    assert dialog.open_url_button is None


def test_web_login_has_the_open_button(qtbot):
    dialog = _dialog(qtbot)
    assert dialog.open_url_button is not None


def test_copy_buttons_are_disabled_without_a_clipboard(qtbot):
    dialog = _dialog(qtbot, _credential(username="ana", password="secret"))
    assert dialog.copy_username_button is not None
    assert not dialog.copy_username_button.isEnabled()
    assert not dialog.copy_password_button.isEnabled()


def test_copy_buttons_are_enabled_with_a_clipboard_and_a_value(qtbot):
    clipboard = SecretClipboard(clipboard=_FakeBoard())
    dialog = _dialog(
        qtbot,
        _credential(username="ana", password="secret"),
        clipboard=clipboard,
    )
    assert dialog.copy_username_button.isEnabled()
    assert dialog.copy_password_button.isEnabled()


def test_multiline_field_is_a_plain_text_area(qtbot):
    dialog = _dialog(qtbot, _credential(kind="confidential"))
    assert isinstance(dialog._inputs["content"], QPlainTextEdit)
    dialog._inputs["content"].setPlainText("line one\nline two")
    dialog.name.setText("Note")
    assert _save(dialog).isEnabled()
    assert dialog.result_credential().fields == {
        "content": "line one\nline two"
    }


# Dialog: layout


def test_two_fields_share_a_row_of_the_form(qtbot):
    dialog = _dialog(qtbot, _credential(kind="card"))
    holder = dialog._inputs["holder"]
    number = dialog._inputs["number"]
    assert _grid_row(dialog, holder) == _grid_row(dialog, number)
    assert _grid_column(dialog, holder) < _grid_column(dialog, number)


def test_pairs_of_fields_fill_the_row_from_the_left(qtbot):
    dialog = _dialog(qtbot, _credential(kind="card"))
    # Each pair is a label and a field, so the second pair starts at 2.
    assert _grid_column(dialog, dialog._inputs["holder"]) == 1
    assert _grid_column(dialog, dialog._inputs["number"]) == 3
    assert _grid_row(dialog, dialog._inputs["cvv"]) == _grid_row(
        dialog, dialog._inputs["expiry"]
    )
    assert _grid_row(dialog, dialog._inputs["expiry"]) > _grid_row(
        dialog, dialog._inputs["holder"]
    )


def test_form_is_dense(qtbot):
    dialog = _dialog(qtbot)
    assert dialog.property("dense") is True


def test_attachment_list_is_short(qtbot):
    dialog = _dialog(qtbot)
    assert dialog.attachment_list.maximumHeight() == 94
    assert dialog.attachment_list.minimumHeight() == 94


def test_attachment_header_fits_the_tails_of_letters(qtbot):
    dialog = _dialog(qtbot)
    header = dialog.attachment_list.header()
    assert header.height() >= header.fontMetrics().height() + 10


def test_attachment_header_fits_with_a_larger_dialog_font(qapp, qtbot):
    normal = qapp.font()
    larger = QFont(normal)
    larger.setPointSizeF(max(normal.pointSizeF(), 9.0) * 2)
    qapp.setFont(larger)
    try:
        dialog = _dialog(qtbot)
        header = dialog.attachment_list.header()
        assert header.height() >= header.fontMetrics().height() + 10
    finally:
        qapp.setFont(normal)


# Dialog: height of the long texts


def test_confidential_description_and_content_get_three_more_lines(qtbot):
    dialog = _dialog(qtbot, _credential(kind="confidential"))
    extra = 3 * dialog.fontMetrics().lineSpacing()
    assert dialog.description.height() == 56 + extra
    assert dialog._inputs["content"].height() == 56 + extra


def test_other_structures_keep_the_base_height_of_long_texts(qtbot):
    dialog = _dialog(qtbot)
    assert dialog.description.height() == 56
    dialog = _dialog(qtbot, _credential(kind="ssh_key"))
    assert dialog._inputs["private_key"].height() == 56
    assert dialog.description.height() == 56


def test_description_returns_to_the_base_height_after_confidential(qtbot):
    dialog = _dialog(qtbot, _credential(kind="confidential"))
    _choose_kind(dialog, "web_login")
    assert dialog.description.height() == 56


# Main window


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
    return _FakeBoard()


@pytest.fixture
def make_window(qtbot, service, board):
    created = []

    def build() -> MainWindow:
        session = Session(service)
        window = MainWindow(session, SecretClipboard(clipboard=board))
        qtbot.addWidget(window)
        window.show()
        qtbot.waitExposed(window)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


@pytest.fixture
def menus(monkeypatch):
    shown = []

    class RecordingMenu(QMenu):
        def exec(self, *args, **kwargs):
            shown.append(self)
            return None

    monkeypatch.setattr(main_window, "QMenu", RecordingMenu)
    return shown


@pytest.fixture
def information(monkeypatch):
    """Record the information messages instead of showing them."""
    recorded = []

    class RecordingBox(QMessageBox):
        @staticmethod
        def information(parent, title, text, *args, **kwargs):
            recorded.append(text)
            return QMessageBox.StandardButton.Ok

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def window(make_window):
    return make_window()


def _add(
    service,
    kind: str,
    name: str = "Visa",
    *,
    username: str = "",
    password: str = "",
    url: str = "",
    fields: dict[str, str] | None = None,
) -> Credential:
    """Add a credential of a structure to the first category."""
    category = service.categories()[0]
    return service.add_credential(
        category.id,
        name,
        ICON_NAMES[0],
        url=url,
        username=username,
        password=password,
        kind=kind,
        fields=fields or {},
    )


@pytest.fixture
def card_window(service, make_window):
    service.add_category("Wallet", ICON_NAMES[0])
    _add(service, "card", fields={"holder": "Ana"})
    window = make_window()
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )
    return window


def test_credential_list_has_the_structure_column_after_name(window):
    labels = [
        window.credential_list.headerItem().text(column)
        for column in range(window.credential_list.columnCount())
    ]
    assert labels[:4] == [
        "Name",
        "Credential structure",
        "User name",
        "URL",
    ]


def test_structure_column_shows_the_translated_structure(service, make_window):
    service.add_category("Wallet", ICON_NAMES[0])
    _add(service, "card")
    window = make_window()
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    row = window.credential_list.topLevelItem(0)
    assert row.text(0) == "Visa"
    assert row.text(1) == "Credit and debit cards"


def test_structure_label_of_a_credential(service):
    credential = _credential(kind="bank_pin")
    assert main_window._structure_label(credential) == "Bank PINs"


def test_search_finds_a_credential_by_its_structure_name(service, make_window):
    service.add_category("Wallet", ICON_NAMES[0])
    _add(service, "card", name="Visa")
    _add(
        service,
        "server",
        name="Box",
        password="p",
        fields={"host": "10.0.0.1"},
    )
    window = make_window()
    window.search.setText("Credit and debit")
    names = [
        window.credential_list.topLevelItem(row).text(0)
        for row in range(window.credential_list.topLevelItemCount())
    ]
    assert names == ["Visa"]


def test_category_column_is_hidden_until_a_search(service, make_window):
    service.add_category("Wallet", ICON_NAMES[0])
    window = make_window()
    assert window.credential_list.isColumnHidden(4)
    window.search.setText("Visa")
    assert not window.credential_list.isColumnHidden(4)


def test_copy_user_name_does_nothing_for_a_card(card_window, board):
    board.value = "unchanged"
    card_window.copy_username()
    assert board.value == "unchanged"


def test_copy_password_does_nothing_for_a_card(card_window, board):
    board.value = "unchanged"
    card_window.copy_password()
    assert board.value == "unchanged"


def test_autotype_for_a_card_explains_why_it_is_not_typed(
    card_window, information, monkeypatch
):
    typed = []
    monkeypatch.setattr(
        main_window.autotype,
        "type_credential",
        lambda *args: typed.append(args),
    )
    card_window.autotype()
    assert typed == []
    assert information == [
        "Auto-Type needs a credential structure with a user name and a "
        "password."
    ]


def test_card_menu_disables_copy_and_auto_type(card_window):
    menu = card_window.credential_menu()
    actions = {action.text(): action for action in menu.actions()}
    assert not actions["Copy user name"].isEnabled()
    assert not actions["Copy password"].isEnabled()
    assert not actions["Auto-Type"].isEnabled()


def test_web_login_menu_enables_copy(service, make_window):
    service.add_category("Bank", ICON_NAMES[0])
    _add(
        service,
        "web_login",
        name="Site",
        username="ana",
        password="secret",
    )
    window = make_window()
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )
    menu = window.credential_menu()
    actions = {action.text(): action for action in menu.actions()}
    assert actions["Copy user name"].isEnabled()
    assert actions["Copy password"].isEnabled()


def test_menu_item_texts_do_not_change(card_window):
    menu = card_window.credential_menu()
    texts = [
        "-" if action.isSeparator() else action.text()
        for action in menu.actions()
    ]
    assert texts[:3] == ["Copy user name", "Copy password", "Open URL"]
    assert "Auto-Type" in texts


# SSH keys: the port field


def _ssh_dialog(qtbot, **fields) -> CredentialDialog:
    return _dialog(qtbot, _credential(kind="ssh_key", fields=fields))


def test_host_and_port_share_a_line_in_the_ssh_form(qtbot):
    dialog = _ssh_dialog(qtbot)
    host = dialog._inputs["host"]
    port = dialog._inputs["port"]
    assert _grid_row(dialog, host) == _grid_row(dialog, port)
    assert _grid_column(dialog, host) == 1
    assert _grid_column(dialog, port) == 3


def test_ssh_form_arranges_host_port_then_key_name_then_user_and_password():
    keys = _keys_of_lines(structures.structure("ssh_key").fields)
    assert keys[:3] == [
        ["host", "port"],
        ["key_name"],
        ["username", "password"],
    ]


def test_port_field_shows_22_as_its_placeholder(qtbot):
    dialog = _ssh_dialog(qtbot)
    assert dialog._inputs["port"].placeholderText() == "22"


def test_port_field_refuses_letters_and_numbers_out_of_range(qtbot):
    dialog = _ssh_dialog(qtbot)
    port = dialog._inputs["port"]
    port.setText("2200")
    assert port.hasAcceptableInput()
    port.setText("abc")
    assert not port.hasAcceptableInput()
    port.setText("70000")
    assert not port.hasAcceptableInput()


def test_port_value_is_saved_in_the_fields_and_read_back(qtbot):
    dialog = _ssh_dialog(qtbot)
    dialog.name.setText("Server")
    dialog._inputs["host"].setText("example.com")
    dialog._inputs["port"].setText("2200")
    saved = dialog.result_credential()
    assert saved.fields["port"] == "2200"
    assert saved.fields["host"] == "example.com"

    reopened = _dialog(qtbot, saved)
    assert reopened._inputs["port"].text() == "2200"


@pytest.mark.parametrize(
    ("language", "label"), [("pt_BR", "Porta"), ("es", "Puerto")]
)
def test_port_label_is_translated(qtbot, qapp, language, label):
    translators = install_translators(qapp, language)
    try:
        dialog = _ssh_dialog(qtbot)
        labels = [item.text() for item in dialog.findChildren(QLabel)]
        assert label in labels
        assert "Port" not in labels
    finally:
        for translator in translators:
            qapp.removeTranslator(translator)
