"""Tests of the dialog that maps the columns of a file to the fields.

The dialog is built and inspected but never run modally, so no window
waits for an answer.
"""

import uuid

import pytest
from PySide6.QtWidgets import QLabel

from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.views.import_dialog import (
    ImportMappingDialog,
    field_label,
)

HEADER = ["Name", "User name", "Password", "URL"]
EXAMPLE = ["Mail", "alice", "s3cret-value", "https://m.example"]
BANK = uuid.UUID("11111111-1111-1111-1111-111111111111")
ONLINE = uuid.UUID("22222222-2222-2222-2222-222222222222")
CATEGORIES = [(BANK, "Bank"), (ONLINE, "Work / Online")]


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


def _dialog(qtbot, header=HEADER, example=EXAMPLE, categories=CATEGORIES):
    dialog = ImportMappingDialog(header, example, categories)
    qtbot.addWidget(dialog)
    return dialog


def _choose(dialog: ImportMappingDialog, name: str, index: int) -> None:
    """Pick the column ``index`` for a field, or none when ``index`` is -1."""
    combo = dialog._combos[name]
    combo.setCurrentIndex(combo.findData(index))


def _visible_texts(dialog: ImportMappingDialog) -> list[str]:
    return [label.text() for label in dialog.findChildren(QLabel)]


def test_columns_are_preselected_from_their_titles(qtbot):
    dialog = _dialog(qtbot)

    assert dialog.mapping() == {
        "name": 0,
        "username": 1,
        "password": 2,
        "url": 3,
    }
    assert dialog.import_button.isEnabled()


def test_import_button_waits_for_name_user_name_and_password(qtbot):
    dialog = _dialog(qtbot, header=["Foo", "Bar", "Baz"])

    assert not dialog.import_button.isEnabled()

    _choose(dialog, "name", 0)
    _choose(dialog, "username", 1)
    assert not dialog.import_button.isEnabled()

    _choose(dialog, "password", 2)
    assert dialog.import_button.isEnabled()

    _choose(dialog, "username", -1)
    assert not dialog.import_button.isEnabled()


def test_url_is_optional_for_the_import_button(qtbot):
    dialog = _dialog(qtbot, header=["Name", "User name", "Password"])

    assert dialog.import_button.isEnabled()
    assert dialog.mapping() == {"name": 0, "username": 1, "password": 2}


def test_mapping_returns_the_columns_chosen_by_the_user(qtbot):
    header = ["Notes", "Pwd", "Extra", "Login", "Site", "Title", "Ignored"]
    dialog = _dialog(qtbot, header=header, example=["n", "p", "x", "a"] * 2)

    _choose(dialog, "description", 0)
    _choose(dialog, "password", 1)
    _choose(dialog, "username", 3)
    _choose(dialog, "url", 4)
    _choose(dialog, "name", 5)

    assert dialog.mapping() == {
        "description": 0,
        "password": 1,
        "username": 3,
        "url": 4,
        "name": 5,
    }


def test_fallback_is_a_new_category_until_an_existing_one_is_chosen(qtbot):
    dialog = _dialog(qtbot)

    assert dialog.fallback_id() is None
    assert dialog.fallback.itemText(0) == "Imported (new category)"

    dialog.fallback.setCurrentIndex(dialog.fallback.findText("Work / Online"))

    assert dialog.fallback_id() == ONLINE


def test_example_shows_the_chosen_column_and_masks_the_password(qtbot):
    dialog = _dialog(qtbot)

    assert dialog._previews["name"].text() == "Mail"
    assert dialog._previews["username"].text() == "alice"
    assert dialog._previews["password"].text() == "•" * 8
    assert all("s3cret" not in text for text in _visible_texts(dialog))


def test_example_follows_a_changed_column(qtbot):
    dialog = _dialog(qtbot)

    _choose(dialog, "name", 3)

    assert dialog._previews["name"].text() == "https://m.example"


def test_example_is_empty_for_a_field_without_a_column(qtbot):
    dialog = _dialog(qtbot)

    _choose(dialog, "description", -1)

    assert dialog._previews["description"].text() == ""


def test_labels_are_translated_to_portuguese(qtbot, install):
    install("pt_BR")
    dialog = _dialog(qtbot)

    assert field_label("username") == "Usuário"
    assert field_label("password") == "Senha"
    assert dialog.import_button.text() == "Importar"
    assert dialog.fallback.itemText(0) == "Importadas (nova categoria)"


def test_labels_are_translated_to_spanish(qtbot, install):
    install("es")
    dialog = _dialog(qtbot)

    assert field_label("username") == "Usuario"
    assert field_label("url") == "URL"
    assert dialog.import_button.text() == "Importar"
    assert dialog.fallback.itemText(0) == "Importadas (nueva categoría)"
