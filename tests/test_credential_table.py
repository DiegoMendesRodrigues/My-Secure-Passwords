"""Tests for the import and export of credentials as CSV and XLSX.

Every file is written under ``tmp_path``. Each test that reads a file
back checks that the text comes out exactly as it went in.
"""

import codecs
import csv
import io
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from openpyxl import Workbook, load_workbook

from my_secure_passwords.core import credential_table
from my_secure_passwords.core.credential_table import (
    COLUMNS,
    SKIPPED_DUPLICATE,
    SKIPPED_INVALID,
    SKIPPED_NO_NAME,
    SKIPPED_NO_PASSWORD,
    SKIPPED_NO_USERNAME,
    Imported,
    Skipped,
    check_mapping,
    csv_bytes,
    detect_columns,
    export_file,
    export_table,
    import_file,
    import_rows,
    map_columns,
    mark_formula,
    unmark_formula,
    xlsx_bytes,
)
from my_secure_passwords.core.errors import (
    ExportFormatError,
    ImportFormatError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
FALLBACK = "Imported"

# Values that spreadsheets, CSV readers and XLSX writers handle badly.
HOSTILE = [
    "=1+1",
    "+cmd|' /C calc'!A0",
    "-2",
    "@SUM(A1:A2)",
    "\tindented",
    "\rcarriage return",
    "'=x",
    "''-1",
    "'",
    "'=",
    "'-x",
    "x'-",
    "it's",
    "a,b;c",
    'say "hi" and "bye"',
    "line one\nline two",
    "Ação, ñandú e çedilha",
    "\U0001f510 with an emoji",
    "  spaces at both ends  ",
    "semi;colon",
]


def placement(vault: VaultService) -> list[tuple]:
    """Return every credential with the place it is in, sorted."""
    categories = {item.id: item for item in vault.categories()}
    rows = []
    for category in categories.values():
        parent = categories.get(category.parent_id)
        top = parent.name if parent else category.name
        sub = category.name if parent else ""
        for item in vault.credentials(category.id):
            rows.append(
                (
                    top,
                    sub,
                    item.name,
                    item.description,
                    item.url,
                    item.username,
                    item.password,
                )
            )
    return sorted(rows)


def parse_csv(data: bytes) -> list[list[str]]:
    """Read CSV bytes the way a spreadsheet program would."""
    text = data.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text, newline="")))


def read_back_xlsx(data: bytes):
    """Open XLSX bytes with openpyxl without reading the cached values."""
    return load_workbook(io.BytesIO(data)).active


@pytest.fixture
def source(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Return the vault that credentials are exported from."""
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def target(tmp_path: Path, kdf: KdfParams) -> Iterator[VaultService]:
    """Return the vault that credentials are imported into."""
    storage = SqliteRepository.create(tmp_path / "target.db")
    yield VaultService.create(storage, PASSWORD, kdf)
    storage.close()


def add_hostile_credentials(vault: VaultService) -> None:
    """Add one credential per hostile value, in a root category."""
    bank = vault.add_category("Bank", "bank")
    for index, value in enumerate(HOSTILE):
        vault.add_credential(
            bank.id,
            f"Entry {index:02d}",
            "key-round",
            description=value,
            username=value,
            password=value,
        )


# Formula marks


@pytest.mark.parametrize(
    "value", ["=1+1", "+1", "-1", "@cmd", "\tx", "\rx", "'=x", "''-1"]
)
def test_mark_and_unmark_are_inverse_for_formula_starts(value: str):
    marked = mark_formula(value)
    assert marked != value
    assert unmark_formula(marked) == value


@pytest.mark.parametrize(
    "value", ["plain", "a=b", " =x", "'x", "", "'", "''", "x'-"]
)
def test_values_that_are_not_formulas_are_left_alone(value: str):
    assert mark_formula(value) == value
    assert unmark_formula(value) == value


# CSV export


@pytest.mark.parametrize(
    "value", ["=x", "+x", "-x", "@x", "\tx", "\rx", "'=x", "''-1"]
)
def test_csv_marks_text_that_starts_like_a_formula(value: str):
    rows = parse_csv(csv_bytes([list(COLUMNS), [value]]))
    assert rows[1][0] == mark_formula(value)
    assert rows[1][0] != value


def test_csv_leaves_other_text_unmarked():
    values = ["plain", "a=b", " =x", "x'-", "name"]
    rows = parse_csv(csv_bytes([list(COLUMNS), values]))
    assert rows[1] == values


def test_csv_starts_with_a_utf8_byte_order_mark():
    data = csv_bytes([list(COLUMNS)])
    assert data.startswith(codecs.BOM_UTF8)


def test_csv_header_is_not_marked():
    rows = parse_csv(csv_bytes([list(COLUMNS), ["=Bank"] + [""] * 6]))
    assert rows[0] == list(COLUMNS)


# XLSX export


def test_xlsx_stores_every_cell_as_text_and_never_as_a_formula():
    table = [
        list(COLUMNS),
        ["=SUM(1,1)", "+1", "@x", "'=x", "", "-2", "\tquoted"],
        ["Bank", "", '=HYPERLINK("x")', "p", "q", "r", "s"],
    ]
    sheet = read_back_xlsx(xlsx_bytes(table))
    for row_number, row in enumerate(table, start=1):
        for column, text in enumerate(row, start=1):
            cell = sheet.cell(row=row_number, column=column)
            assert (cell.value or "") == text
            if cell.value is not None:
                assert cell.data_type == "s"


def test_xlsx_does_not_add_a_formula_mark():
    sheet = read_back_xlsx(xlsx_bytes([list(COLUMNS), ["=x"] * 7]))
    assert sheet["A2"].value == "=x"
    assert sheet["A2"].data_type == "s"


def test_xlsx_accepts_a_text_of_the_maximum_length():
    text = "a" * credential_table.MAX_CELL_LENGTH
    sheet = read_back_xlsx(xlsx_bytes([["Name"], [text]]))
    assert sheet["A2"].value == text


def test_xlsx_refuses_a_text_longer_than_a_cell():
    too_long = "a" * (credential_table.MAX_CELL_LENGTH + 1)
    with pytest.raises(ExportFormatError):
        xlsx_bytes([["Name"], [too_long]])


@pytest.mark.parametrize("character", ["\x00", "\x01"])
def test_xlsx_refuses_characters_it_cannot_hold(character: str):
    with pytest.raises(ExportFormatError):
        xlsx_bytes([["Name"], [f"bad{character}text"]])


def test_export_of_an_illegal_character_to_xlsx_is_refused(
    source: VaultService, tmp_path: Path
):
    bank = source.add_category("Bank", "bank")
    source.add_credential(bank.id, "Bad", "key-round", password="a\x01b")
    with pytest.raises(ExportFormatError):
        export_file(source, tmp_path / "out.xlsx")


# Export layout and files


def test_export_table_of_an_empty_vault_is_the_header_only(
    source: VaultService,
):
    assert export_table(source) == [list(COLUMNS)]


def test_export_table_orders_by_place_ignoring_accents(source: VaultService):
    zeta = source.add_category("Zeta", "folder")
    eclair = source.add_category("Éclair", "folder")
    beta = source.add_category("Beta", "folder", eclair.id)
    source.add_credential(zeta.id, "Lion", "key-round")
    source.add_credential(eclair.id, "Éclair", "key-round")
    source.add_credential(eclair.id, "Eba", "key-round")
    source.add_credential(beta.id, "Cz", "key-round")

    rows = export_table(source)
    assert rows[0] == list(COLUMNS)
    assert [row[:3] for row in rows[1:]] == [
        ["Éclair", "", "Eba"],
        ["Éclair", "", "Éclair"],
        ["Éclair", "Beta", "Cz"],
        ["Zeta", "", "Lion"],
    ]


def test_export_file_returns_the_number_of_credentials(
    source: VaultService, tmp_path: Path
):
    add_hostile_credentials(source)
    count = export_file(source, tmp_path / "out.csv")
    assert count == len(HOSTILE)


def test_export_file_overwrites_an_existing_file(
    source: VaultService, tmp_path: Path
):
    path = tmp_path / "out.csv"
    path.write_bytes(b"old content that must disappear")
    export_file(source, path)
    data = path.read_bytes()
    assert b"old content" not in data
    assert data.startswith(codecs.BOM_UTF8)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_exported_file_is_readable_only_by_its_owner(
    source: VaultService, tmp_path: Path
):
    path = tmp_path / "out.csv"
    export_file(source, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_export_file_chooses_xlsx_by_extension(
    source: VaultService, tmp_path: Path
):
    path = tmp_path / "out.XLSX"
    export_file(source, path)
    assert path.read_bytes()[:2] == b"PK"


# CSV and XLSX round trips


def test_csv_round_trip_keeps_hostile_values_exactly(
    source: VaultService, target: VaultService, tmp_path: Path
):
    add_hostile_credentials(source)
    path = tmp_path / "out.csv"
    export_file(source, path)
    report = import_file(target, path, FALLBACK)
    assert report.credentials == len(HOSTILE)
    assert report.skipped == []
    assert placement(target) == [
        (
            "Bank",
            "",
            f"Entry {index:02d}",
            value,
            "",
            value,
            value,
        )
        for index, value in enumerate(HOSTILE)
    ]


def test_xlsx_round_trip_keeps_hostile_values_exactly(
    source: VaultService, target: VaultService, tmp_path: Path
):
    add_hostile_credentials(source)
    path = tmp_path / "out.xlsx"
    export_file(source, path)
    report = import_file(target, path, FALLBACK)
    assert report.credentials == len(HOSTILE)
    assert placement(target) == placement(source)


def test_xlsx_formula_is_read_as_text_and_not_evaluated(
    target: VaultService, tmp_path: Path
):
    workbook = Workbook()
    sheet = workbook.active
    sheet.append(["Name", "User name", "Password"])
    sheet.append(["Formula", "=1+1", "=SUM(2,3)"])
    path = tmp_path / "formulas.xlsx"
    workbook.save(path)

    report = import_file(target, path, FALLBACK)
    assert report.credentials == 1
    credential = target.credentials(target.categories()[0].id)[0]
    assert credential.username == "=1+1"
    assert credential.password == "=SUM(2,3)"


def test_unmark_applies_to_csv_only(target: VaultService):
    rows = [["Name", "User name", "Password"], ["Site", "ann", "'=x"]]
    import_rows(target, rows, FALLBACK, marked=False)
    assert target.credentials(target.categories()[0].id)[0].password == "'=x"


def test_marked_import_removes_the_csv_mark(target: VaultService):
    rows = [["Name", "User name", "Password"], ["Site", "ann", "'=x"]]
    import_rows(target, rows, FALLBACK, marked=True)
    assert target.credentials(target.categories()[0].id)[0].password == "=x"


# Reading files


@pytest.mark.parametrize(
    ("text", "delimiter"),
    [
        ("Name;URL;User name;Password", ";"),
        ("Name\tURL\tUser name\tPassword", "\t"),
    ],
    ids=["semicolon", "tab"],
)
def test_semicolon_and_tab_delimiters_are_detected(
    target: VaultService, tmp_path: Path, text: str, delimiter: str
):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\r\n")
    writer.writerow(["Site", "https://s.example", "ann", "a,b;c"])
    path = tmp_path / "delimited.csv"
    path.write_bytes((text + "\r\n" + buffer.getvalue()).encode("utf-8"))

    import_file(target, path, FALLBACK)
    credential = target.credentials(target.categories()[0].id)[0]
    assert credential.username == "ann"
    assert credential.password == "a,b;c"


def test_cp1252_file_is_accepted(target: VaultService, tmp_path: Path):
    text = (
        "Nome,URL,Usuário,Senha,Descrição\r\n"
        "Banco São Paulo,https://banco.example,José,senha-ç-é,"
        "Conta própria\r\n"
    )
    path = tmp_path / "cp1252.csv"
    path.write_bytes(text.encode("cp1252"))

    report = import_file(target, path, FALLBACK)
    assert report.credentials == 1
    credential = target.credentials(target.categories()[0].id)[0]
    assert credential.name == "Banco São Paulo"
    assert credential.username == "José"
    assert credential.password == "senha-ç-é"
    assert credential.description == "Conta própria"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (
            [
                "Categoria",
                "Subcategoria",
                "Nome",
                "Descrição",
                "URL",
                "Usuário",
                "Senha",
            ],
            {
                "category": 0,
                "subcategory": 1,
                "name": 2,
                "description": 3,
                "url": 4,
                "username": 5,
                "password": 6,
            },
        ),
        (
            ["Nombre", "Clave", "Usuario", "Descripción", "Web Site"],
            {
                "name": 0,
                "password": 1,
                "username": 2,
                "description": 3,
                "url": 4,
            },
        ),
        (
            ["name", "url", "username", "password", "note"],
            {
                "name": 0,
                "url": 1,
                "username": 2,
                "password": 3,
                "description": 4,
            },
        ),
        (
            [
                "folder",
                "name",
                "login_uri",
                "login_username",
                "login_password",
                "notes",
            ],
            {
                "category": 0,
                "name": 1,
                "url": 2,
                "username": 3,
                "password": 4,
                "description": 5,
            },
        ),
        (
            ["Group", "Title", "Username", "Password", "URL", "Notes"],
            {
                "category": 0,
                "name": 1,
                "username": 2,
                "password": 3,
                "url": 4,
                "description": 5,
            },
        ),
    ],
    ids=["program", "spanish", "chrome", "bitwarden", "keepass"],
)
def test_known_column_names_are_mapped(header: list[str], expected: dict):
    assert map_columns(header) == expected


def test_column_names_ignore_case_accents_and_spaces():
    found = map_columns(["  NOME ", "uRl", "USUÁRIO", "Sénha"])
    assert found == {"name": 0, "url": 1, "username": 2, "password": 3}


@pytest.mark.parametrize(
    "header",
    [
        ["Category", "Username", "Password"],
        ["Folder", "Login", "Pass"],
        ["Name", "Foo", "Bar"],
        ["URL", "Username", "Password"],
    ],
    ids=[
        "no name",
        "no name, known columns",
        "one known",
        "url is not a name",
    ],
)
def test_unrecognized_columns_are_refused(header: list[str]):
    with pytest.raises(ImportFormatError):
        map_columns(header)


def test_detect_columns_returns_only_the_recognized_fields():
    assert detect_columns(["Foo", "Login", "Bar"]) == {"username": 1}


def test_detect_columns_keeps_the_first_column_of_a_field():
    found = detect_columns(["Title", "Name", "User", "Login"])
    assert found == {"name": 0, "username": 2}


def test_detect_columns_never_raises_on_an_empty_header():
    assert detect_columns([]) == {}
    assert detect_columns(["", "   "]) == {}


def test_map_columns_accepts_a_url_free_header():
    found = map_columns(["Name", "User name", "Password"])
    assert found == {"name": 0, "username": 1, "password": 2}


@pytest.mark.parametrize(
    "mapping",
    [
        {"username": 1, "password": 2},
        {"name": 0, "password": 2},
        {"name": 0, "username": 1},
    ],
    ids=["no name", "no user name", "no password"],
)
def test_check_mapping_requires_name_user_name_and_password(
    mapping: dict[str, int],
):
    with pytest.raises(ImportFormatError):
        check_mapping(mapping, 3)


@pytest.mark.parametrize(
    "mapping",
    [
        {"name": 0, "username": 1, "password": 3},
        {"name": 0, "username": 1, "password": -1},
    ],
    ids=["after the last column", "negative"],
)
def test_check_mapping_refuses_a_column_outside_the_table(
    mapping: dict[str, int],
):
    with pytest.raises(ImportFormatError):
        check_mapping(mapping, 3)


def test_check_mapping_accepts_optional_fields_without_a_column():
    check_mapping({"name": 0, "username": 1, "password": 2}, 3)


@pytest.mark.parametrize(
    ("file_name", "data"),
    [
        ("empty.csv", b""),
        ("binary.csv", bytes(range(256)) * 4),
        ("unknown.csv", b"Foo,Bar\r\n1,2\r\n"),
        ("broken.xlsx", b"this is not a workbook"),
    ],
    ids=["empty", "binary", "unknown columns", "invalid xlsx"],
)
def test_unreadable_files_are_refused(
    target: VaultService, tmp_path: Path, file_name: str, data: bytes
):
    path = tmp_path / file_name
    path.write_bytes(data)
    with pytest.raises(ImportFormatError):
        import_file(target, path, FALLBACK)


def test_file_above_the_size_limit_is_refused(
    target: VaultService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(credential_table, "MAX_FILE_SIZE", 10)
    path = tmp_path / "big.csv"
    path.write_bytes(b"Name,Password\r\nSite,pass\r\n")
    with pytest.raises(ImportFormatError):
        import_file(target, path, FALLBACK)


@pytest.mark.parametrize("suffix", [".csv", ".xlsx"])
def test_file_with_too_many_rows_is_refused(
    target: VaultService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    suffix: str,
):
    monkeypatch.setattr(credential_table, "MAX_ROWS", 2)
    table = [["Name", "Password"]] + [[f"Site {n}", "p"] for n in range(3)]
    path = tmp_path / f"many{suffix}"
    if suffix == ".csv":
        path.write_bytes(csv_bytes(table))
    else:
        path.write_bytes(xlsx_bytes(table))
    with pytest.raises(ImportFormatError):
        import_file(target, path, FALLBACK)


# Importing rows


def test_empty_rows_are_ignored(target: VaultService):
    rows = [
        ["Name", "User name", "Password"],
        [],
        ["", "   "],
        ["Site", "ann", "p"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert report.skipped == []


def test_row_without_name_is_skipped_with_its_line(
    target: VaultService,
):
    rows = [
        ["Name", "URL", "Username", "Password"],
        ["Site", "", "ann", "p1"],
        [],
        ["", "", "bob", "p2"],
        ["Other", "", "cy", "p3"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 2
    assert report.skipped == [Skipped(4, SKIPPED_NO_NAME)]


def test_row_without_name_is_skipped_even_with_a_url(target: VaultService):
    rows = [
        ["Name", "URL", "User name", "Password"],
        ["", "https://a.example", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 0
    assert report.skipped == [Skipped(2, SKIPPED_NO_NAME)]
    assert placement(target) == []


def test_url_alone_does_not_make_a_row_valid(target: VaultService):
    rows = [
        ["Name", "URL", "User name", "Password"],
        ["", "https://a.example", "", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 0
    assert report.skipped == [Skipped(2, SKIPPED_NO_NAME)]


def test_row_with_a_name_but_no_user_name_is_skipped_even_with_a_url(
    target: VaultService,
):
    rows = [
        ["Name", "URL", "User name", "Password"],
        ["Site", "https://a.example", "", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 0
    assert report.skipped == [Skipped(2, SKIPPED_NO_USERNAME, "Site")]


def test_empty_url_is_accepted(target: VaultService):
    rows = [
        ["Name", "URL", "User name", "Password"],
        ["Site", "", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert report.skipped == []
    credential = target.credentials(target.categories()[0].id)[0]
    assert credential.url == ""


def test_file_without_url_column_is_imported(target: VaultService):
    rows = [
        ["Name", "User name", "Password"],
        ["Site", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert placement(target) == [(FALLBACK, "", "Site", "", "", "ann", "pw")]


def test_explicit_mapping_ignores_the_header_and_its_order(
    target: VaultService,
):
    # Unknown titles, extra columns, and the fields in an odd order.
    rows = [
        ["Notes", "Pwd", "Extra", "Login", "Site", "Title", "Ignored"],
        ["n1", "pw1", "x", "ann", "https://a.example", "Mail", "y"],
        ["n2", "pw2", "x", "bob", "", "Bank", "y"],
    ]
    mapping = {
        "description": 0,
        "password": 1,
        "username": 3,
        "url": 4,
        "name": 5,
    }
    report = import_rows(target, rows, FALLBACK, mapping=mapping)
    assert report.credentials == 2
    assert placement(target) == [
        (FALLBACK, "", "Bank", "n2", "", "bob", "pw2"),
        (FALLBACK, "", "Mail", "n1", "https://a.example", "ann", "pw1"),
    ]


def test_explicit_mapping_without_a_required_field_is_refused(
    target: VaultService,
):
    rows = [["Name", "User name", "Password"], ["Site", "ann", "pw"]]
    with pytest.raises(ImportFormatError):
        import_rows(target, rows, FALLBACK, mapping={"name": 0, "username": 1})
    assert placement(target) == []


def test_explicit_mapping_with_a_column_outside_the_table_is_refused(
    target: VaultService,
):
    rows = [["Name", "User name", "Password"], ["Site", "ann", "pw"]]
    mapping = {"name": 0, "username": 1, "password": 2, "url": 7}
    with pytest.raises(ImportFormatError):
        import_rows(target, rows, FALLBACK, mapping=mapping)


def test_fallback_id_places_rows_without_category_in_that_category(
    target: VaultService,
):
    work = target.add_category("Work", "briefcase")
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["", "Site", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK, fallback_id=work.id)
    assert report.categories == 0
    assert [item.name for item in target.categories()] == ["Work"]
    assert placement(target) == [("Work", "", "Site", "", "", "ann", "pw")]


def test_fallback_id_does_not_move_rows_that_name_a_category(
    target: VaultService,
):
    work = target.add_category("Work", "briefcase")
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["Bank", "Site", "ann", "pw"],
    ]
    import_rows(target, rows, FALLBACK, fallback_id=work.id)
    assert placement(target) == [("Bank", "", "Site", "", "", "ann", "pw")]


def test_fallback_id_takes_a_subcategory_row_to_the_root_fallback(
    target: VaultService,
):
    work = target.add_category("Work", "briefcase")
    rows = [
        ["Category", "Subcategory", "Name", "User name", "Password"],
        ["", "Child", "X", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK, fallback_id=work.id)
    assert report.categories == 0
    assert [item.name for item in target.categories()] == ["Work"]
    assert placement(target) == [("Work", "", "X", "", "", "ann", "pw")]


def test_fallback_id_is_used_for_the_rows_that_have_no_category(
    target: VaultService,
):
    work = target.add_category("Work", "briefcase")
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["", "Site", "ann", "pw"],
        ["Bank", "Shop", "bob", "pw2"],
    ]
    report = import_rows(target, rows, FALLBACK, fallback_id=work.id)
    assert report.credentials == 2
    assert report.categories == 1
    assert placement(target) == [
        ("Bank", "", "Shop", "", "", "bob", "pw2"),
        ("Work", "", "Site", "", "", "ann", "pw"),
    ]


def test_report_lists_imported_credentials_without_passwords(
    target: VaultService,
):
    bank = target.add_category("Bank", "bank")
    target.add_category("Online", "globe", parent_id=bank.id)
    rows = [
        ["Category", "Subcategory", "Name", "URL", "User name", "Password"],
        ["Bank", "Online", "Shop", "https://s.example", "ann", "secret-1"],
        ["", "", "Mail", "", "bob", "secret-2"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.imported == [
        Imported(2, "Shop", "Bank / Online", "https://s.example", "ann"),
        Imported(3, "Mail", FALLBACK, "", "bob"),
    ]
    for item in report.imported:
        assert "secret" not in repr(item)
        assert not hasattr(item, "password")


def test_row_without_user_name_is_skipped_with_its_line(
    target: VaultService,
):
    rows = [
        ["Name", "User name", "Password"],
        ["Site", "ann", "p1"],
        ["Mail", "", "p2"],
        ["Bank", "   ", "p3"],
        ["Shop", "bob", "p4"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 2
    assert report.skipped == [
        Skipped(3, SKIPPED_NO_USERNAME, "Mail"),
        Skipped(4, SKIPPED_NO_USERNAME, "Bank"),
    ]
    assert [row[2] for row in placement(target)] == ["Shop", "Site"]


def test_row_without_password_is_skipped_with_its_line(
    target: VaultService,
):
    rows = [
        ["Name", "User name", "Password"],
        ["Site", "ann", ""],
        ["Mail", "bob", "p2"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert report.skipped == [Skipped(2, SKIPPED_NO_PASSWORD, "Site")]
    assert [row[2] for row in placement(target)] == ["Mail"]


@pytest.mark.parametrize(
    ("row", "reason"),
    [
        (["", "ann", "pw"], SKIPPED_NO_NAME),
        (["  ", "ann", "pw"], SKIPPED_NO_NAME),
        (["", "", "pw"], SKIPPED_NO_NAME),
        (["", "ann", ""], SKIPPED_NO_NAME),
        (["Site", "", ""], SKIPPED_NO_USERNAME),
        (["Site", "  ", "pw"], SKIPPED_NO_USERNAME),
        (["Site", "", "pw"], SKIPPED_NO_USERNAME),
        (["Site", "ann", ""], SKIPPED_NO_PASSWORD),
    ],
    ids=[
        "no name",
        "blank name",
        "no name or user name",
        "no name or password",
        "no user name or password",
        "blank user name",
        "no user name",
        "no password",
    ],
)
def test_missing_fields_are_checked_name_then_user_then_password(
    target: VaultService, row: list[str], reason: str
):
    rows = [["Name", "User name", "Password"], row]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 0
    assert report.skipped == [Skipped(2, reason, row[0].strip())]
    assert placement(target) == []


def test_importing_twice_does_not_duplicate_the_credentials(
    target: VaultService,
):
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["Bank", "Site", "ann", "pw"],
    ]
    first = import_rows(target, rows, FALLBACK)
    second = import_rows(target, rows, FALLBACK)
    assert first.credentials == 1
    assert first.categories == 1
    assert second.credentials == 0
    assert second.categories == 0
    assert second.skipped == [Skipped(2, SKIPPED_DUPLICATE, "Site")]
    assert len(target.credentials(target.categories()[0].id)) == 1


def test_identical_row_in_the_same_file_is_skipped(target: VaultService):
    rows = [
        ["Category", "Name", "URL", "User name", "Password"],
        ["Bank", "Site", "https://s.example", "ann", "pw"],
        ["Bank", "Site", "https://s.example", "ann", "pw"],
        ["Bank", "Site", "https://s.example", "ann", "other"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 2
    assert report.skipped == [Skipped(3, SKIPPED_DUPLICATE, "Site")]
    assert len(target.credentials(target.categories()[0].id)) == 2


def test_credential_already_in_the_vault_is_skipped(target: VaultService):
    bank = target.add_category("Bank", "bank")
    target.add_credential(
        bank.id,
        "Site",
        "key-round",
        url="https://s.example",
        username="ann",
        password="pw",
    )
    rows = [
        ["Category", "Name", "URL", "User name", "Password"],
        ["Bank", "Site", "https://s.example", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 0
    assert report.skipped == [Skipped(2, SKIPPED_DUPLICATE, "Site")]
    assert len(target.credentials(bank.id)) == 1


@pytest.mark.parametrize(
    "row",
    [
        ["Bank", "Site", "https://other.example", "ann", "pw"],
        ["Bank", "Site", "https://s.example", "bob", "pw"],
        ["Bank", "Site", "https://s.example", "ann", "other"],
        ["Bank", "Other", "https://s.example", "ann", "pw"],
        ["Shop", "Site", "https://s.example", "ann", "pw"],
    ],
    ids=["url", "user name", "password", "name", "category"],
)
def test_credential_differing_in_one_field_is_imported(
    target: VaultService, row: list[str]
):
    bank = target.add_category("Bank", "bank")
    target.add_credential(
        bank.id,
        "Site",
        "key-round",
        url="https://s.example",
        username="ann",
        password="pw",
    )
    rows = [["Category", "Name", "URL", "User name", "Password"], row]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert report.skipped == []


def test_missing_category_uses_the_fallback(target: VaultService):
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["", "Site", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.categories == 1
    assert placement(target) == [(FALLBACK, "", "Site", "", "", "ann", "pw")]


def test_subcategory_without_category_goes_directly_to_the_fallback(
    target: VaultService,
):
    rows = [
        ["Category", "Subcategory", "Name", "User name", "Password"],
        ["", "Child", "X", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.categories == 1
    assert [item.name for item in target.categories()] == [FALLBACK]
    assert placement(target) == [(FALLBACK, "", "X", "", "", "ann", "pw")]


def test_existing_categories_are_reused_ignoring_case(target: VaultService):
    bank = target.add_category("Bank", "bank")
    rows = [
        ["Category", "Name", "User name", "Password"],
        ["BANK", "X", "a", "p"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.categories == 0
    assert target.credentials(bank.id)[0].name == "X"
    assert len(target.categories()) == 1


def test_existing_credentials_are_not_changed(target: VaultService):
    bank = target.add_category("Bank", "bank")
    existing = target.add_credential(
        bank.id, "Site", "key-round", username="old", password="old-pass"
    )
    rows = [
        ["Category", "Name", "Username", "Password"],
        ["Bank", "Site", "new", "new-pass"],
    ]
    import_rows(target, rows, FALLBACK)

    stored = {item.id: item for item in target.credentials(bank.id)}
    assert stored[existing.id].username == "old"
    assert stored[existing.id].password == "old-pass"
    assert len(stored) == 2


def test_oversized_field_is_skipped_and_the_import_goes_on(
    target: VaultService,
):
    rows = [
        ["Name", "User name", "Password"],
        ["Big", "ann", "x" * (64 * 1024 + 1)],
        ["Small", "bob", "p"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert report.skipped == [Skipped(2, SKIPPED_INVALID, "Big")]
    assert placement(target)[0][2] == "Small"


def test_short_rows_are_accepted(target: VaultService):
    rows = [
        ["Category", "Name", "User name", "Password", "Description", "URL"],
        ["Bank", "Site", "ann", "pw"],
    ]
    report = import_rows(target, rows, FALLBACK)
    assert report.credentials == 1
    assert placement(target) == [("Bank", "", "Site", "", "", "ann", "pw")]


@pytest.mark.parametrize(
    ("header", "row", "expected"),
    [
        (
            ["name", "url", "username", "password", "note"],
            ["Site", "https://s.example", "alice", "pw1", "note1"],
            (
                "Imported",
                "",
                "Site",
                "note1",
                "https://s.example",
                "alice",
                "pw1",
            ),
        ),
        (
            [
                "folder",
                "name",
                "login_uri",
                "login_username",
                "login_password",
                "notes",
            ],
            ["Work", "Mail", "https://m.example", "bob", "pw2", "n2"],
            ("Work", "", "Mail", "n2", "https://m.example", "bob", "pw2"),
        ),
        (
            ["Group", "Title", "Username", "Password", "URL", "Notes"],
            ["Internet", "Shop", "carol", "pw3", "https://shop.example", "n3"],
            (
                "Internet",
                "",
                "Shop",
                "n3",
                "https://shop.example",
                "carol",
                "pw3",
            ),
        ),
    ],
    ids=["chrome", "bitwarden", "keepass"],
)
def test_exports_of_other_managers_are_imported(
    target: VaultService,
    tmp_path: Path,
    header: list[str],
    row: list[str],
    expected: tuple,
):
    path = tmp_path / "other.csv"
    path.write_bytes(csv_bytes([header, row]))
    import_file(target, path, FALLBACK)
    assert placement(target) == [expected]


def test_xlsx_that_expands_too_much_is_refused(monkeypatch):
    book = Workbook()
    book.active.append(["a", "b"])
    buffer = io.BytesIO()
    book.save(buffer)
    monkeypatch.setattr(credential_table, "MAX_EXPANDED_SIZE", 10)
    with pytest.raises(ImportFormatError):
        credential_table.read_xlsx(buffer.getvalue())
