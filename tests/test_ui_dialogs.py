"""Tests of the category, credential, generator and password dialogs."""

import uuid

import pytest
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QPushButton,
)

from my_secure_passwords.core.password_generator import (
    LATIN,
    MAX_LENGTH,
    MIN_LENGTH,
)
from my_secure_passwords.core.strength import MAX_SCORE, password_score
from my_secure_passwords.models.entities import Category, Credential
from my_secure_passwords.ui.icons import ICON_NAMES, icon
from my_secure_passwords.ui.views import credential_dialog
from my_secure_passwords.ui.views.category_dialog import CategoryDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.generator_dialog import GeneratorDialog
from my_secure_passwords.ui.views.password_dialog import (
    ChangePasswordDialog,
)
from my_secure_passwords.utils.clipboard import SecretClipboard

STRONG = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"


def _button_box(dialog) -> QDialogButtonBox:
    return dialog.findChild(QDialogButtonBox)


def _save(dialog):
    return _button_box(dialog).button(QDialogButtonBox.StandardButton.Save)


def _button(dialog, text):
    for button in dialog.findChildren(QPushButton):
        if button.text() == text:
            return button
    raise AssertionError(f"no button named {text!r}")


# Category dialog


def _category(name="Bank", icon=ICON_NAMES[0], parent_id=None, version=0):
    return Category(uuid.uuid4(), name, icon, parent_id, version)


def test_new_category_has_the_new_title(qtbot):
    dialog = CategoryDialog(_category(name=""), [], False)
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "New category"


def test_saved_category_has_the_edit_title(qtbot):
    dialog = CategoryDialog(_category(version=3), [], False)
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "Edit category"


def test_empty_name_cannot_be_saved(qtbot):
    dialog = CategoryDialog(_category(name=""), [], False)
    qtbot.addWidget(dialog)
    assert not _save(dialog).isEnabled()


def test_blank_name_cannot_be_saved(qtbot):
    dialog = CategoryDialog(_category(name=""), [], False)
    qtbot.addWidget(dialog)
    dialog.name.setText("   ")
    assert not _save(dialog).isEnabled()


def test_name_enables_saving(qtbot):
    dialog = CategoryDialog(_category(name=""), [], False)
    qtbot.addWidget(dialog)
    dialog.name.setText("Bank")
    assert _save(dialog).isEnabled()


def test_result_strips_the_name_and_keeps_the_icon(qtbot):
    original = _category(name="", icon=ICON_NAMES[3])
    dialog = CategoryDialog(original, [], False)
    qtbot.addWidget(dialog)
    dialog.name.setText("  Bank  ")
    dialog.icons.select(ICON_NAMES[5])
    result = dialog.result_category()
    assert result.name == "Bank"
    assert result.icon == ICON_NAMES[5]
    assert result.id == original.id
    assert result.parent_id is None


def test_parent_choices_are_the_other_root_categories(qtbot):
    alpha = _category("Alpha")
    beta = _category("Beta")
    dialog = CategoryDialog(beta, [alpha, beta], False)
    qtbot.addWidget(dialog)
    labels = [
        dialog.parent_box.itemText(row)
        for row in range(dialog.parent_box.count())
    ]
    assert labels == ["(top level)", "Alpha"]


def test_category_with_subcategories_stays_at_the_top(qtbot):
    alpha = _category("Alpha")
    dialog = CategoryDialog(alpha, [alpha], True)
    qtbot.addWidget(dialog)
    assert dialog.parent_box.count() == 1
    assert dialog.parent_box.currentText() == "(top level)"


def test_subcategory_shows_its_parent_and_keeps_it(qtbot):
    parent = _category("Alpha")
    child = _category("Child", parent_id=parent.id, version=2)
    dialog = CategoryDialog(child, [parent], False)
    qtbot.addWidget(dialog)
    assert dialog.parent_box.currentText() == "Alpha"
    assert dialog.result_category().parent_id == parent.id


def test_moving_to_the_top_level_clears_the_parent(qtbot):
    parent = _category("Alpha")
    child = _category("Child", parent_id=parent.id, version=2)
    dialog = CategoryDialog(child, [parent], False)
    qtbot.addWidget(dialog)
    dialog.parent_box.setCurrentIndex(0)
    assert dialog.result_category().parent_id is None


def test_category_cannot_be_its_own_parent(qtbot):
    alpha = _category("Alpha")
    dialog = CategoryDialog(alpha, [alpha], False)
    qtbot.addWidget(dialog)
    assert dialog.parent_box.findData(str(alpha.id)) == -1


# Credential dialog


def _credential(**fields):
    values = {
        "id": uuid.uuid4(),
        "category_id": uuid.uuid4(),
        "name": "Mail",
        "icon": ICON_NAMES[0],
        "description": "Work account",
        "url": "mail.example.com",
        "username": "ana",
        "password": "first-secret",
    }
    values.update(fields)
    return Credential(**values)


def test_new_credential_has_the_new_title(qtbot):
    credential = _credential(name="", version=0)
    dialog = CredentialDialog(credential, [], None)
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "New credential"


def test_saved_credential_has_the_edit_title(qtbot):
    dialog = CredentialDialog(_credential(version=1), [], None)
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "Edit credential"


def test_credential_form_shows_every_field(qtbot):
    credential = _credential()
    categories = [(credential.category_id, "Bank")]
    dialog = CredentialDialog(credential, categories, None)
    qtbot.addWidget(dialog)
    assert dialog.category.currentData() == str(credential.category_id)
    assert dialog.name.text() == "Mail"
    assert dialog.description.toPlainText() == "Work account"
    assert dialog.url.text() == "mail.example.com"
    assert dialog.username.text() == "ana"
    assert dialog.password.text() == "first-secret"


def test_category_list_uses_the_given_labels(qtbot):
    first, second = uuid.uuid4(), uuid.uuid4()
    credential = _credential(category_id=second)
    categories = [(first, "Bank"), (second, "Work / Mail")]
    dialog = CredentialDialog(credential, categories, None)
    qtbot.addWidget(dialog)
    assert [
        dialog.category.itemText(row) for row in range(dialog.category.count())
    ] == ["Bank", "Work / Mail"]
    assert dialog.category.currentData() == str(second)


def test_empty_credential_name_cannot_be_saved(qtbot):
    dialog = CredentialDialog(_credential(name=""), [], None)
    qtbot.addWidget(dialog)
    assert not _save(dialog).isEnabled()
    dialog.name.setText("Mail")
    assert _save(dialog).isEnabled()


def test_result_keeps_every_field(qtbot):
    credential = _credential()
    target = uuid.uuid4()
    dialog = CredentialDialog(
        credential,
        [(credential.category_id, "Bank"), (target, "Work")],
        None,
    )
    qtbot.addWidget(dialog)
    dialog.category.setCurrentIndex(dialog.category.findData(str(target)))
    dialog.name.setText("  Mail  ")
    dialog.description.setPlainText("New note")
    dialog.url.setText(" mail.example.com ")
    dialog.username.setText("ana.maria")
    dialog.password.setText("second-secret")
    dialog.icons.select(ICON_NAMES[2])
    result = dialog.result_credential()
    assert result.id == credential.id
    assert result.category_id == target
    assert result.name == "Mail"
    assert result.description == "New note"
    assert result.url == "mail.example.com"
    assert result.username == "ana.maria"
    assert result.password == "second-secret"
    assert result.icon == ICON_NAMES[2]


def _same_drawing(qicon, expected) -> bool:
    """Tell whether two icons are drawn with the same pixels."""
    first = qicon.pixmap(48, 48).toImage()
    second = expected.pixmap(48, 48).toImage()
    return first == second


def test_show_button_reveals_and_hides_the_password(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    assert dialog.password.echoMode() == QLineEdit.EchoMode.Password
    dialog.show_button.click()
    assert dialog.password.echoMode() == QLineEdit.EchoMode.Normal
    assert dialog.show_button.toolTip() == "Hide"
    dialog.show_button.click()
    assert dialog.password.echoMode() == QLineEdit.EchoMode.Password
    assert dialog.show_button.toolTip() == "Show"


def test_show_button_is_icon_only(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    assert dialog.show_button.text() == ""
    assert dialog.show_button.accessibleName() == "Show"


def test_show_button_draws_an_eye_while_hidden(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    assert _same_drawing(dialog.show_button.icon(), icon("eye", "#ffffff"))


def test_show_button_draws_a_crossed_eye_while_visible(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    dialog.show_button.click()
    assert _same_drawing(dialog.show_button.icon(), icon("eye-off", "#ffffff"))
    assert not _same_drawing(dialog.show_button.icon(), icon("eye", "#ffffff"))


def test_generate_button_is_icon_only_with_a_gear(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    assert dialog.generate_button.text() == ""
    assert dialog.generate_button.toolTip() == "Generate"
    assert dialog.generate_button.accessibleName() == "Generate"
    assert _same_drawing(
        dialog.generate_button.icon(), icon("settings", "#ffffff")
    )


def test_save_and_cancel_have_icons_and_text(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    buttons = _button_box(dialog)
    save = buttons.button(QDialogButtonBox.StandardButton.Save)
    cancel = buttons.button(QDialogButtonBox.StandardButton.Cancel)
    assert save.text() == "Save"
    assert cancel.text() == "Cancel"
    assert _same_drawing(save.icon(), icon("save", "#ffffff"))
    assert _same_drawing(cancel.icon(), icon("x", "#ffffff"))


def test_icon_buttons_have_the_same_size(qtbot):
    clipboard = SecretClipboard(clipboard=_FakeBoard())
    dialog = CredentialDialog(_credential(), [], None, clipboard=clipboard)
    qtbot.addWidget(dialog)
    buttons = [
        dialog.open_url_button,
        dialog.copy_username_button,
        dialog.copy_password_button,
        dialog.show_button,
        dialog.generate_button,
    ]
    sizes = {(button.width(), button.height()) for button in buttons}
    assert len(sizes) == 1


def test_icon_buttons_are_34_by_28(qtbot):
    clipboard = SecretClipboard(clipboard=_FakeBoard())
    dialog = CredentialDialog(_credential(), [], None, clipboard=clipboard)
    qtbot.addWidget(dialog)
    for button in (
        dialog.open_url_button,
        dialog.copy_username_button,
        dialog.copy_password_button,
        dialog.show_button,
        dialog.generate_button,
    ):
        assert (button.width(), button.height()) == (34, 26)


def test_strength_bar_follows_the_typed_password(qtbot):
    dialog = CredentialDialog(_credential(password=""), [], None)
    qtbot.addWidget(dialog)
    assert dialog.strength.score == 0
    dialog.password.setText(STRONG)
    assert dialog.strength.score > 0
    assert dialog.strength._label.text().endswith(f"/{MAX_SCORE}")


def test_generated_password_replaces_the_field(qtbot, monkeypatch):
    def accept(self, *args):
        self.preview.setText("Gen3rated!Pass")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(GeneratorDialog, "exec", accept)
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    dialog.generate_button.click()
    assert dialog.password.text() == "Gen3rated!Pass"


def test_cancelled_generator_keeps_the_password(qtbot, monkeypatch):
    def reject(self, *args):
        self.preview.setText("Ignored!Value")
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(GeneratorDialog, "exec", reject)
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    dialog.generate_button.click()
    assert dialog.password.text() == "first-secret"


# Generator dialog


def _checkbox(dialog, key):
    return dialog.boxes[key]


def test_generator_defaults_to_sixteen_characters(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    assert dialog.length.value() == 16
    assert len(dialog.password()) == 16


def test_generator_length_range_matches_the_policy(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    assert dialog.length.minimum() == MIN_LENGTH == 8
    assert dialog.length.maximum() == MAX_LENGTH == 32


@pytest.mark.parametrize("length", [MIN_LENGTH, 20, MAX_LENGTH])
def test_changing_the_length_changes_the_password(qtbot, length):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    dialog.length.setValue(length)
    assert len(dialog.password()) == length


def test_digits_only_generates_digits(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    for key in dialog.boxes:
        _checkbox(dialog, key).setChecked(key == "digits")
    assert dialog.password().isdigit()


def test_latin_only_generates_accented_letters(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    for key in dialog.boxes:
        _checkbox(dialog, key).setChecked(key == "latin")
    assert dialog.password()
    assert set(dialog.password()) <= set(LATIN)


def test_no_character_class_disables_accepting(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    for key in dialog.boxes:
        _checkbox(dialog, key).setChecked(False)
    assert dialog.password() == ""
    assert not dialog._ok.isEnabled()


def test_checking_a_class_again_enables_accepting(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    for key in dialog.boxes:
        _checkbox(dialog, key).setChecked(False)
    _checkbox(dialog, "lowercase").setChecked(True)
    assert dialog._ok.isEnabled()
    assert dialog.password().islower()


def test_generate_another_gives_a_new_password(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    first = dialog.password()
    _button(dialog, "Generate another").click()
    assert dialog.password() != first
    assert len(dialog.password()) == len(first)


def test_generator_strength_bar_rates_the_password(qtbot):
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)
    dialog.length.setValue(24)
    assert dialog.strength.score >= 8


# Change master password dialog


def test_change_password_needs_the_current_password(qtbot):
    dialog = ChangePasswordDialog()
    qtbot.addWidget(dialog)
    dialog.new.setText("brand new password")
    dialog.repeat.setText("brand new password")
    assert not dialog.save.isEnabled()
    dialog.current.setText("old")
    assert dialog.save.isEnabled()


def test_new_password_must_have_the_minimum_length(qtbot):
    dialog = ChangePasswordDialog()
    qtbot.addWidget(dialog)
    dialog.current.setText("old")
    dialog.new.setText("1234567")
    dialog.repeat.setText("1234567")
    assert not dialog.save.isEnabled()


def test_new_password_must_match_its_repetition(qtbot):
    dialog = ChangePasswordDialog()
    qtbot.addWidget(dialog)
    dialog.current.setText("old")
    dialog.new.setText("brand new password")
    dialog.repeat.setText("brand new passwort")
    assert not dialog.save.isEnabled()
    dialog.repeat.setText("brand new password")
    assert dialog.save.isEnabled()


def test_change_password_strength_bar_follows_the_new_password(qtbot):
    dialog = ChangePasswordDialog()
    qtbot.addWidget(dialog)
    dialog.new.setText(STRONG)
    assert dialog.strength.score == password_score(STRONG)
    assert dialog.strength._label.text() == (
        f"{password_score(STRONG)}/{MAX_SCORE}"
    )


def test_change_password_fields_are_masked(qtbot):
    dialog = ChangePasswordDialog()
    qtbot.addWidget(dialog)
    for field in (dialog.current, dialog.new, dialog.repeat):
        assert field.echoMode() == QLineEdit.EchoMode.Password


# Credential form rules


class _FakeBoard:
    """Stand-in for the system clipboard that keeps the text in memory."""

    def __init__(self) -> None:
        self.value = ""

    def setMimeData(self, data) -> None:
        self.value = data.text()

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


class _RecordingDesktop:
    """Stand-in for QDesktopServices that only records the addresses."""

    opened: list[str] = []

    @classmethod
    def openUrl(cls, url, *args, **kwargs) -> bool:
        cls.opened.append(url.toString())
        return True


@pytest.fixture
def opened(monkeypatch):
    """Record the addresses handed to the system browser."""
    _RecordingDesktop.opened = []
    monkeypatch.setattr(
        credential_dialog, "QDesktopServices", _RecordingDesktop
    )
    return _RecordingDesktop.opened


def _form(url: str = "", clipboard=None) -> CredentialDialog:
    """Return the form of a credential whose category is listed."""
    credential = _credential(url=url)
    categories = [(credential.category_id, "Bank")]
    return CredentialDialog(credential, categories, None, clipboard=clipboard)


def test_new_url_starts_with_the_https_prefix(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    assert dialog.url.text() == "https://"


def test_bare_prefix_is_saved_as_no_url(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    assert dialog.result_credential().url == ""


def test_stored_url_is_shown_as_it_is(qtbot):
    dialog = _form(url="https://mail.example.com")
    qtbot.addWidget(dialog)
    assert dialog.url.text() == "https://mail.example.com"
    assert dialog.result_credential().url == "https://mail.example.com"


def test_typed_full_url_does_not_duplicate_the_prefix(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    dialog.url.setCursorPosition(len(dialog.url.text()))
    qtbot.keyClicks(dialog.url, "https://example.com")
    assert dialog.url.text() == "https://example.com"
    assert dialog.result_credential().url == "https://example.com"


def test_pasted_full_url_does_not_duplicate_the_prefix(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    pasted = "https://https://example.com"
    dialog.url.setText(pasted)
    dialog.url.textEdited.emit(pasted)
    assert dialog.url.text() == "https://example.com"


def test_pasted_http_url_keeps_its_scheme(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    pasted = "https://http://intranet.example.com"
    dialog.url.setText(pasted)
    dialog.url.textEdited.emit(pasted)
    assert dialog.url.text() == "http://intranet.example.com"


@pytest.mark.parametrize("label", ["Name *", "User name *", "Password *"])
def test_required_fields_are_marked(qtbot, label):
    dialog = _form()
    qtbot.addWidget(dialog)
    labels = {widget.text() for widget in dialog.findChildren(QLabel)}
    assert label in labels


def test_url_is_not_marked_as_required(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    labels = {widget.text() for widget in dialog.findChildren(QLabel)}
    assert "Website" in labels
    assert "Website *" not in labels


@pytest.mark.parametrize(
    ("field", "blank"),
    [("name", ""), ("username", ""), ("username", "   "), ("password", "")],
)
def test_blank_required_field_blocks_saving(qtbot, field, blank):
    dialog = _form()
    qtbot.addWidget(dialog)
    getattr(dialog, field).setText(blank)
    assert not _save(dialog).isEnabled()


def test_filled_required_fields_allow_saving(qtbot):
    dialog = _form()
    qtbot.addWidget(dialog)
    assert _save(dialog).isEnabled()


def test_copy_buttons_copy_through_the_secret_clipboard(qtbot, qapp):
    board = _FakeBoard()
    clipboard = SecretClipboard(clipboard=board)
    dialog = CredentialDialog(_credential(), [], None, clipboard=clipboard)
    qtbot.addWidget(dialog)
    dialog.copy_username_button.click()
    assert board.text() == "ana"
    assert clipboard.is_pending
    dialog.copy_password_button.click()
    assert board.text() == "first-secret"


def test_copy_buttons_are_disabled_without_a_clipboard(qtbot):
    dialog = CredentialDialog(_credential(), [], None)
    qtbot.addWidget(dialog)
    assert not dialog.copy_username_button.isEnabled()
    assert not dialog.copy_password_button.isEnabled()


def test_copy_buttons_are_disabled_for_empty_fields(qtbot, qapp):
    clipboard = SecretClipboard(clipboard=_FakeBoard())
    dialog = CredentialDialog(_credential(), [], None, clipboard=clipboard)
    qtbot.addWidget(dialog)
    dialog.username.setText("")
    assert not dialog.copy_username_button.isEnabled()
    dialog.password.setText("")
    assert not dialog.copy_password_button.isEnabled()
    dialog.username.setText("ana")
    dialog.password.setText("x")
    assert dialog.copy_username_button.isEnabled()
    assert dialog.copy_password_button.isEnabled()


@pytest.mark.parametrize(
    ("typed", "enabled"),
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
def test_open_url_button_needs_a_valid_address(qtbot, typed, enabled):
    dialog = _form()
    qtbot.addWidget(dialog)
    dialog.url.setText(typed)
    assert dialog.open_url_button.isEnabled() is enabled


def test_open_url_button_opens_a_valid_address(qtbot, opened):
    dialog = _form()
    qtbot.addWidget(dialog)
    dialog.url.setText("example.com")
    dialog.open_url_button.click()
    assert opened == ["https://example.com"]


def test_open_url_button_does_nothing_when_empty(qtbot, opened):
    dialog = _form()
    qtbot.addWidget(dialog)
    dialog.open_url_button.click()
    assert opened == []


def test_copy_password_button_is_right_of_generate(qtbot):
    """The order is password, show, generate and copy."""
    category = uuid.uuid4()
    dialog = CredentialDialog(
        Credential(uuid.uuid4(), category, "n", "key"), [(category, "c")]
    )
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)

    positions = [
        widget.x()
        for widget in (
            dialog.password,
            dialog.show_button,
            dialog.generate_button,
            dialog.copy_password_button,
        )
    ]

    assert positions == sorted(positions)


def test_save_and_cancel_are_marked_as_tall(qtbot):
    """Both buttons get the taller style."""
    category = uuid.uuid4()
    dialog = CredentialDialog(
        Credential(uuid.uuid4(), category, "n", "key"), [(category, "c")]
    )
    qtbot.addWidget(dialog)
    box = dialog.findChild(QDialogButtonBox)

    assert all(button.property("tall") for button in box.buttons())
