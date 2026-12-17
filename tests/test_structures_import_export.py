"""Tests of the export and import of credential structures.

The table has two more columns than before, Structure and Details, and the
files written before them are still read. Details holds the fields of the
structure as a JSON object.
"""

import csv
import json
from pathlib import Path

import pytest

from my_secure_passwords.core import credential_table
from my_secure_passwords.core.credential_table import (
    BASE_COLUMNS,
    COLUMNS,
    SKIPPED_DUPLICATE,
    SKIPPED_NO_PASSWORD,
    export_file,
    export_table,
    import_file,
    import_rows,
    is_marked,
    read_file_marked,
)
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
CARD_DETAILS = {"holder": "Ana Souza", "number": "4111111111111111"}


@pytest.fixture
def source(vault_path: Path, kdf: KdfParams) -> VaultService:
    """Return a new vault with a card and a web login."""
    storage = SqliteRepository.create(vault_path)
    service = VaultService.create(storage, PASSWORD, kdf)
    category = service.add_category("Wallet", "wallet")
    service.add_credential(
        category.id,
        "Visa",
        "key-round",
        kind="card",
        fields=dict(CARD_DETAILS),
    )
    service.add_credential(
        category.id,
        "Site",
        "key-round",
        url="https://site.example.com",
        username="ana",
        password="site-secret",
    )
    return service


@pytest.fixture
def target(tmp_path: Path, kdf: KdfParams) -> VaultService:
    """Return a new empty vault to import into."""
    storage = SqliteRepository.create(tmp_path / "target.db")
    return VaultService.create(storage, PASSWORD, kdf)


def _row(**cells: str) -> list[str]:
    """Return a row of the table with the given cells filled in."""
    values = dict.fromkeys(COLUMNS, "")
    values.update(cells)
    return [values[name] for name in COLUMNS]


def _card_row(name: str = "Visa", details: str | None = None) -> list[str]:
    if details is None:
        details = json.dumps(CARD_DETAILS)
    return _row(
        Category="Wallet",
        Name=name,
        Structure="card",
        Details=details,
    )


# Export


def test_export_has_nine_columns_with_structure_and_details(source):
    header, *_rows = export_table(source)
    assert len(header) == 9
    assert header == list(COLUMNS)
    assert header[-2:] == ["Structure", "Details"]
    assert header[:7] == list(BASE_COLUMNS)


def test_export_writes_the_kind_of_each_credential(source):
    _header, *rows = export_table(source)
    kinds = {row[2]: row[7] for row in rows}
    assert kinds == {"Visa": "card", "Site": "web_login"}


def test_export_details_keep_only_the_extra_fields(source):
    _header, *rows = export_table(source)
    visa = next(row for row in rows if row[2] == "Visa")
    assert json.loads(visa[8]) == CARD_DETAILS


def test_export_details_are_empty_for_a_web_login(source):
    _header, *rows = export_table(source)
    site = next(row for row in rows if row[2] == "Site")
    assert site[8] == ""
    assert site[6] == "site-secret"


def test_csv_export_has_the_nine_columns(source, tmp_path: Path):
    path = tmp_path / "export.csv"
    count = export_file(source, path)
    assert count == 2
    with path.open(encoding="utf-8-sig", newline="") as handle:
        header, *rows = list(csv.reader(handle))
    assert header == list(COLUMNS)
    assert len(rows) == 2
    assert all(len(row) == 9 for row in rows)


# Round trips


def test_csv_round_trip_keeps_the_card(source, target, tmp_path: Path):
    path = tmp_path / "vault.csv"
    export_file(source, path)
    report = import_file(target, path, "Imported")
    assert report.credentials == 2

    cards = [
        item
        for category in target.categories()
        for item in target.credentials(category.id)
        if item.name == "Visa"
    ]
    assert len(cards) == 1
    assert cards[0].kind == "card"
    assert cards[0].fields == CARD_DETAILS


def test_xlsx_round_trip_keeps_the_card(source, target, tmp_path: Path):
    path = tmp_path / "vault.xlsx"
    export_file(source, path)
    report = import_file(target, path, "Imported")
    assert report.credentials == 2

    cards = [
        item
        for category in target.categories()
        for item in target.credentials(category.id)
        if item.name == "Visa"
    ]
    assert cards[0].kind == "card"
    assert cards[0].fields == CARD_DETAILS


def test_importing_the_same_csv_twice_adds_nothing(
    source, target, tmp_path: Path
):
    path = tmp_path / "vault.csv"
    export_file(source, path)
    import_file(target, path, "Imported")
    again = import_file(target, path, "Imported")
    assert again.credentials == 0
    assert {item.reason for item in again.skipped} == {SKIPPED_DUPLICATE}


# Files written before the structures


def test_seven_column_file_is_still_read_and_marked(tmp_path: Path):
    path = tmp_path / "old.csv"
    rows = [
        list(BASE_COLUMNS),
        ["Bank", "", "Site", "", "https://s.example", "ana", "pw"],
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        csv.writer(handle).writerows(rows)

    read, marked = read_file_marked(path)
    assert marked is True
    assert is_marked(path, read) is True
    assert read[0] == list(BASE_COLUMNS)


def test_seven_column_file_imports_as_web_logins(target, tmp_path: Path):
    rows = [
        list(BASE_COLUMNS),
        ["Bank", "", "Site", "", "https://s.example", "ana", "pw"],
    ]
    report = import_rows(target, rows, "Imported", marked=True)
    assert report.credentials == 1
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert item.kind == "web_login"
    assert item.username == "ana"
    assert item.password == "pw"
    assert item.fields == {}


def test_other_program_file_is_not_marked(tmp_path: Path):
    path = tmp_path / "other.csv"
    rows = [["Title", "Login", "Pass"], ["Site", "ana", "pw"]]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        csv.writer(handle).writerows(rows)
    read, marked = read_file_marked(path)
    assert marked is False
    assert is_marked(path, read) is False


# Import of the new columns


def test_unknown_structure_is_imported_as_a_web_login(target):
    rows = [
        list(COLUMNS),
        _row(
            Category="Misc",
            Name="Thing",
            Structure="spaceship_key",
            URL="https://x.example",
            **{"User name": "ana"},
            Password="pw",
        ),
    ]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert item.kind == "web_login"


def test_card_details_are_imported_as_fields(target):
    rows = [list(COLUMNS), _card_row()]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert item.kind == "card"
    assert item.fields == CARD_DETAILS


@pytest.mark.parametrize(
    "details",
    ["{not json", '["holder", "Ana"]', "42", "null"],
    ids=["broken-json", "list", "number", "null"],
)
def test_invalid_details_are_dropped(target, details):
    rows = [list(COLUMNS), _card_row(details=details)]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert item.kind == "card"
    assert item.fields == {}


def test_details_keys_the_structure_does_not_have_are_dropped(target):
    details = json.dumps({"holder": "Ana", "spaceship": "x", "pin": ""})
    rows = [list(COLUMNS), _card_row(details=details)]
    import_rows(target, rows, "Imported")
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert item.fields == {"holder": "Ana"}


def test_details_that_repeat_a_core_key_are_dropped(target):
    details = json.dumps({"holder": "Ana", "username": "hijack"})
    rows = [list(COLUMNS), _card_row(details=details)]
    import_rows(target, rows, "Imported")
    [item] = [
        stored
        for category in target.categories()
        for stored in target.credentials(category.id)
    ]
    assert "username" not in item.fields


def test_card_without_user_name_or_password_is_imported(target):
    rows = [list(COLUMNS), _card_row()]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1
    assert report.skipped == []


def test_web_login_without_password_is_still_skipped(target):
    rows = [
        list(COLUMNS),
        _row(
            Category="Misc",
            Name="Site",
            Structure="web_login",
            **{"User name": "ana"},
        ),
    ]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 0
    assert [item.reason for item in report.skipped] == [SKIPPED_NO_PASSWORD]


def test_same_name_with_other_details_is_not_a_duplicate(target):
    rows = [
        list(COLUMNS),
        _card_row(details=json.dumps({"holder": "Ana", "number": "1"})),
        _card_row(details=json.dumps({"holder": "Ana", "number": "2"})),
    ]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 2
    assert report.skipped == []


def test_duplicate_card_is_skipped(target):
    rows = [list(COLUMNS), _card_row(), _card_row()]
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1
    assert [item.reason for item in report.skipped] == [SKIPPED_DUPLICATE]


def test_structure_column_is_recognized_in_other_languages(target):
    header = [
        "Categoria",
        "Nome",
        "Usuário",
        "Senha",
        "Estrutura",
        "Detalhes",
    ]
    rows = [
        header,
        [
            "Wallet",
            "Visa",
            "",
            "",
            "card",
            json.dumps(CARD_DETAILS),
        ],
    ]
    mapping = credential_table.detect_columns(header)
    assert mapping["structure"] == 4
    assert mapping["details"] == 5
    report = import_rows(target, rows, "Imported")
    assert report.credentials == 1


def test_detect_columns_finds_structure_and_details():
    found = credential_table.detect_columns(
        ["Name", "User name", "Password", "Structure", "Details"]
    )
    assert found["structure"] == 3
    assert found["details"] == 4
