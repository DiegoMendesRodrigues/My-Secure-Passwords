"""Tests of the readers for the export files of other password managers.

Every sample is built in the test from strings or bytes and written under
``tmp_path``. Passwords with formula marks, quotes, markup and accents must
come back exactly as they went in, and the rows keep their order.
"""

import csv
import html
import io
import json
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from my_secure_passwords.core import credential_table, import_formats
from my_secure_passwords.core.credential_table import (
    COLUMNS,
    SKIPPED_NO_PASSWORD,
    SKIPPED_NO_USERNAME,
    csv_bytes,
    import_file,
    is_marked,
)
from my_secure_passwords.core.errors import ImportFormatError
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.views import transfer

PASSWORD = "correct horse battery staple"
FALLBACK = "Imported"

# Formula-like, quoted, marked up and accented; no leading or trailing
# spaces, so that the formats that trim cells keep it as it is.
H = "=2+3 'ação\"<&>;,"
H_PRO = "=2+3 'ação<&>;|"
H_K1 = 'a"b\\c=1'
FORMULA = "=cmd|' /C calc'!A0"

LASTPASS_HEADER = [
    "url",
    "username",
    "password",
    "extra",
    "name",
    "grouping",
    "fav",
]
_STARS = "*" * 33
_DASHES = "-" * 33


@dataclass(frozen=True)
class Sample:
    """An export file, the rows its reader must give and the skipped rows.

    ``rows`` are the data rows as ``read_any`` returns them, with the
    category as read (empty when the file has none). ``skipped`` maps the
    name of each row that is not imported to its reason.
    """

    filename: str
    data: bytes
    rows: list
    skipped: dict


def _csv(rows: list[list[str]]) -> bytes:
    text = io.StringIO()
    csv.writer(text, lineterminator="\n").writerows(rows)
    return text.getvalue().encode("utf-8")


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _login(user: str, password: str) -> dict:
    return {
        "loginFields": [
            {"designation": "username", "value": user},
            {"designation": "password", "value": password},
        ]
    }


def _keepass1_quote(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _keepass1_csv() -> bytes:
    rows = [
        ["Mail", "alice", H_K1, "https://m.example", "first line\nsecond"],
        ["Bank", "bob", "x", "", ""],
    ]
    lines = ['"Account","Login Name","Password","Web Site","Comments"']
    for row in rows:
        lines.append(",".join(_keepass1_quote(cell) for cell in row))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _tr(*cells: str) -> str:
    return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


def _keeper_html_with(password: str) -> bytes:
    lines = [
        "<html><body><table>",
        _tr("#", "Title", "User", "Password", "URL", "Notes", "Date"),
        _tr(
            "1",
            "Mail",
            "alice",
            html.escape(password),
            "https://m.example",
            "line one<br>line two",
            "2026",
        ),
        _tr("2", "Bank", "bob", "", "https://b.example", "", "2026"),
        "</table></body></html>",
    ]
    return "\n".join(lines).encode("utf-8")


def _keeper_html() -> bytes:
    return _keeper_html_with(H)


def _codewallet_text() -> str:
    return "\n".join(
        [
            _STARS,
            "Mail account",
            _DASHES,
            "Category: Work",
            "User name: alice",
            f"Password: {H}",
            "URL: https://m.example",
            "Notes: first note",
            "  second line",
            "Date: 2026",
            _STARS,
            "Bank",
            _DASHES,
            "User: bob",
            "Password: pw2",
            _STARS,
            "",
        ]
    )


def _onepassword_pro() -> bytes:
    eleven = [
        "x",
        "Mail",
        "alice",
        "pw1",
        "https://m.example",
        "2026-01-01",
        "n1\\nn2",
        "pw1b",
        "",
        "Work",
        "custom",
    ]
    ten = [
        "Bank",
        "bob",
        H_PRO,
        "https://b.example",
        "2026-01-02",
        '"a tab\tinside"',
        "",
        "",
        "Personal",
        "",
    ]
    return "\n".join("\t".join(row) for row in (eleven, ten)).encode("utf-8")


def _onepassword_export() -> bytes:
    mail = {
        "overview": {"title": "Mail", "url": "https://m.example"},
        "details": {**_login("alice", H), "notesPlain": "note 1"},
    }
    old = {
        "overview": {"title": "Old"},
        "details": _login("a", "b"),
        "trashed": True,
    }
    archived = {
        "overview": {"title": "Archived"},
        "details": _login("c", "d"),
        "state": "archived",
    }
    shop = {
        "overview": {
            "title": "Shop",
            "urls": [{"url": "https://s.example"}],
        },
        "details": _login("bob", "b2"),
    }
    nopass = {
        "overview": {"title": "Nopass"},
        "details": _login("x", ""),
    }
    document = {
        "accounts": [
            {
                "vaults": [
                    {
                        "attrs": {"name": "Personal"},
                        "items": [mail, old, archived],
                    },
                    {
                        "attrs": {"name": "Work"},
                        "items": [shop, nopass],
                    },
                ]
            }
        ]
    }
    return _zip({"export.data": json.dumps(document).encode("utf-8")})


KEEPASS2 = f"""<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><RecycleBinUUID>BIN</RecycleBinUUID></Meta>
  <Root>
    <Group>
      <Name>Database</Name>
      <UUID>ROOT</UUID>
      <Entry>
        <String><Key>Title</Key><Value>Root entry</Value></String>
        <String><Key>UserName</Key><Value>root</Value></String>
        <String><Key>Password</Key><Value>r00t</Value></String>
      </Entry>
      <Entry>
        <String><Key>Title</Key><Value>Bank</Value></String>
        <String><Key>UserName</Key><Value>bob</Value></String>
      </Entry>
      <Group>
        <Name>Email</Name>
        <UUID>MAIL</UUID>
        <Entry>
          <String><Key>Title</Key><Value>Mail</Value></String>
          <String><Key>UserName</Key><Value>alice</Value></String>
          <String><Key>Password</Key><Value>{escape(H)}</Value></String>
          <String><Key>URL</Key><Value>https://mail.example</Value></String>
          <String><Key>Notes</Key><Value>line one&#10;line two</Value></String>
          <History>
            <Entry>
              <String><Key>Title</Key><Value>Old</Value></String>
              <String><Key>Password</Key><Value>old</Value></String>
            </Entry>
          </History>
        </Entry>
        <Group>
          <Name>Work</Name>
          <UUID>WORK</UUID>
          <Entry>
            <String><Key>Title</Key><Value>Deep</Value></String>
            <String><Key>UserName</Key><Value>dana</Value></String>
            <String><Key>Password</Key><Value>d1</Value></String>
          </Entry>
        </Group>
      </Group>
      <Group>
        <Name>Bin</Name>
        <UUID>BIN</UUID>
        <Entry>
          <String><Key>Title</Key><Value>Gone</Value></String>
          <String><Key>UserName</Key><Value>gone</Value></String>
          <String><Key>Password</Key><Value>gone</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>
""".encode()

KEEPASS1 = f"""<?xml version="1.0" encoding="UTF-8"?>
<pwlist>
  <pwentry>
    <group tree="Work\\">Mail</group>
    <title>Inbox</title>
    <username>alice</username>
    <password>{escape(H)}</password>
    <url>https://m.example</url>
    <notes>n1&#10;n2</notes>
  </pwentry>
  <pwentry>
    <group tree="Work\\Sites\\">Shop</group>
    <title>Store</title>
    <username>carol</username>
    <password>c&amp;1</password>
  </pwentry>
  <pwentry>
    <group tree="">Home</group>
    <title>Gift</title>
    <password>g1</password>
  </pwentry>
</pwlist>
""".encode()

KEEPASSX = f"""<?xml version="1.0" encoding="UTF-8"?>
<database>
  <group>
    <title>Internet</title>
    <entry>
      <title>Mail</title>
      <username>alice</username>
      <password>{escape(H)}</password>
      <url>https://m.example</url>
      <comment>line one<br/>line two</comment>
    </entry>
    <group>
      <title>Shops</title>
      <entry>
        <title>Shop</title>
        <username>carol</username>
        <password>c1</password>
        <url/>
        <comment/>
      </entry>
    </group>
  </group>
</database>
""".encode()

# Written in windows-1252, with a bare ampersand that the reader tolerates.
NPASSWORD = f"""<?xml version="1.0" encoding="windows-1252"?>
<root>
  <folder>Personal
    <folder>Banks
      <record>Bank One
        <login>ann</login>
        <pass>{escape(H)}</pass>
        <link>https://bank.example</link>
        <comments>Conta & cartão</comments>
        <additional>extra</additional>
      </record>
    </folder>
  </folder>
  <record>Loose
    <login>x</login>
    <pass>y</pass>
  </record>
</root>
""".encode("cp1252")

GENERIC_XML = f"""<?xml version="1.0"?>
<passwords>
  <group name="Shopping">
    <item>
      <title>Shop</title>
      <login>carol</login>
      <pwd>{escape(H)}</pwd>
      <site>https://shop.example</site>
      <notes>note</notes>
    </item>
    <group name="Work">
      <item>
        <title>Deep</title>
        <login>dana</login>
        <pwd>d1</pwd>
      </item>
    </group>
  </group>
  <item>
    <title>Top</title>
    <login>tom</login>
    <pwd>t1</pwd>
  </item>
</passwords>
""".encode()

PUX = _onepassword_export()

LASTPASS = _csv(
    [
        LASTPASS_HEADER,
        ["https://m.example", "alice", H, "note1", "Mail", "Work\\Email", "0"],
        ["http://sn", "", "", "secure text", "Note", "Work\\Notes", "0"],
        ["https://b.example", "bob", 'p,w"2', "", "Bank", "", "0"],
        ["https://c.example", "carol", "pw3", "", "Deep", "A\\B\\C", "0"],
        ["https://q.example", "quinn", "'=x", "", "Quote", "", "0"],
    ]
)

CODEWALLET = _codewallet_text().encode("utf-16")

SAMPLES = {
    "keepass2": Sample(
        "keepass2.xml",
        KEEPASS2,
        [
            ("", "", "Root entry", "", "", "root", "r00t"),
            ("", "", "Bank", "", "", "bob", ""),
            (
                "Email",
                "",
                "Mail",
                "line one\nline two",
                "https://mail.example",
                "alice",
                H,
            ),
            ("Email", "Work", "Deep", "", "", "dana", "d1"),
        ],
        {"Bank": SKIPPED_NO_PASSWORD},
    ),
    "keepass1-xml": Sample(
        "keepass1.xml",
        KEEPASS1,
        [
            (
                "Work",
                "Mail",
                "Inbox",
                "n1\nn2",
                "https://m.example",
                "alice",
                H,
            ),
            ("Work", "Sites / Shop", "Store", "", "", "carol", "c&1"),
            ("Home", "", "Gift", "", "", "", "g1"),
        ],
        {"Gift": SKIPPED_NO_USERNAME},
    ),
    "keepass1-csv": Sample(
        "keepass1.csv",
        _keepass1_csv(),
        [
            (
                "",
                "",
                "Mail",
                "first line\nsecond",
                "https://m.example",
                "alice",
                H_K1,
            ),
            ("", "", "Bank", "", "", "bob", "x"),
        ],
        {},
    ),
    "keepassx": Sample(
        "keepassx.xml",
        KEEPASSX,
        [
            (
                "Internet",
                "",
                "Mail",
                "line one\nline two",
                "https://m.example",
                "alice",
                H,
            ),
            ("Internet", "Shops", "Shop", "", "", "carol", "c1"),
        ],
        {},
    ),
    "npassword": Sample(
        "passwords.npw",
        NPASSWORD,
        [
            (
                "Personal",
                "Banks",
                "Bank One",
                "Conta & cartão\nextra",
                "https://bank.example",
                "ann",
                H,
            ),
            ("", "", "Loose", "", "", "x", "y"),
        ],
        {},
    ),
    "generic-xml": Sample(
        "other.xml",
        GENERIC_XML,
        [
            (
                "Shopping",
                "",
                "Shop",
                "note",
                "https://shop.example",
                "carol",
                H,
            ),
            ("Shopping", "Work", "Deep", "", "", "dana", "d1"),
            ("", "", "Top", "", "", "tom", "t1"),
        ],
        {},
    ),
    "1password-export": Sample(
        "export.1pux",
        PUX,
        [
            (
                "Personal",
                "",
                "Mail",
                "note 1",
                "https://m.example",
                "alice",
                H,
            ),
            ("Work", "", "Shop", "", "https://s.example", "bob", "b2"),
            ("Work", "", "Nopass", "", "", "x", ""),
        ],
        {"Nopass": SKIPPED_NO_PASSWORD},
    ),
    "1password-pro": Sample(
        "1password-pro.txt",
        _onepassword_pro(),
        [
            (
                "Work",
                "",
                "Mail",
                "n1\nn2\npw1b",
                "https://m.example",
                "alice",
                "pw1",
            ),
            (
                "Personal",
                "",
                "Bank",
                "a tab\tinside",
                "https://b.example",
                "bob",
                H_PRO,
            ),
        ],
        {},
    ),
    "lastpass": Sample(
        "lastpass.csv",
        LASTPASS,
        [
            (
                "Work",
                "Email",
                "Mail",
                "note1",
                "https://m.example",
                "alice",
                H,
            ),
            ("Work", "Notes", "Note", "secure text", "http://sn", "", ""),
            ("", "", "Bank", "", "https://b.example", "bob", 'p,w"2'),
            (
                "A",
                "B / C",
                "Deep",
                "",
                "https://c.example",
                "carol",
                "pw3",
            ),
            ("", "", "Quote", "", "https://q.example", "quinn", "'=x"),
        ],
        {"Note": SKIPPED_NO_USERNAME},
    ),
    "passphrase-keeper": Sample(
        "passphrase.html",
        _keeper_html(),
        [
            (
                "",
                "",
                "Mail",
                "line one\nline two",
                "https://m.example",
                "alice",
                H,
            ),
            ("", "", "Bank", "", "https://b.example", "bob", ""),
        ],
        {"Bank": SKIPPED_NO_PASSWORD},
    ),
    "codewallet-utf16": Sample(
        "codewallet.txt",
        CODEWALLET,
        [
            (
                "Work",
                "",
                "Mail account",
                "first note\n  second line\nDate: 2026",
                "https://m.example",
                "alice",
                H,
            ),
            ("", "", "Bank", "", "", "bob", "pw2"),
        ],
        {},
    ),
}


def placed(vault: VaultService) -> list[tuple]:
    """Return every credential with its category path, sorted."""
    categories = {item.id: item for item in vault.categories()}
    found = []
    for category in categories.values():
        parent = categories.get(category.parent_id)
        top = parent.name if parent else category.name
        sub = category.name if parent else ""
        for item in vault.credentials(category.id):
            found.append(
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
    return sorted(found)


def _expected(row: tuple) -> tuple:
    """Return where a row of a reader lands in the vault."""
    top, sub, name, description, url, username, password = row
    return (top or FALLBACK, sub, name, description, url, username, password)


def _importable(row: tuple) -> bool:
    return bool(row[2] and row[5] and row[6])


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


@pytest.fixture
def vault(tmp_path: Path, kdf: KdfParams) -> Iterator[VaultService]:
    """Return an unlocked vault that the imports write into."""
    storage = SqliteRepository.create(tmp_path / "target.db")
    yield VaultService.create(storage, PASSWORD, kdf)
    storage.close()


# Readers ---------------------------------------------------------------------


@pytest.mark.parametrize("name", list(SAMPLES))
def test_reader_gives_the_columns_and_rows_in_file_order(name):
    sample = SAMPLES[name]
    suffix = Path(sample.filename).suffix.lower()
    table = credential_table.read_any(suffix, sample.data)
    assert table[0] == list(credential_table.BASE_COLUMNS)
    assert [tuple(row) for row in table[1:]] == sample.rows


def test_keepass2_recycle_bin_and_history_are_left_out():
    table = credential_table.read_any(".xml", KEEPASS2)
    names = [row[2] for row in table[1:]]
    assert "Gone" not in names
    assert "Old" not in names


def test_keepass2_nested_groups_become_category_and_subcategory():
    table = credential_table.read_any(".xml", KEEPASS2)
    deep = [row for row in table[1:] if row[2] == "Deep"]
    assert deep[0][:2] == ["Email", "Work"]


def test_keepass1_group_tree_becomes_category_and_subcategory():
    table = credential_table.read_any(".xml", KEEPASS1)
    assert table[1][:2] == ["Work", "Mail"]
    assert table[2][:2] == ["Work", "Sites / Shop"]


def test_keepassx_br_becomes_a_line_break():
    table = credential_table.read_any(".xml", KEEPASSX)
    assert table[1][3] == "line one\nline two"


def test_passphrase_keeper_br_becomes_a_line_break():
    table = credential_table.read_any(".html", _keeper_html())
    assert table[1][3] == "line one\nline two"


def test_keepass1_csv_escapes_are_undone():
    table = credential_table.read_any(".csv", _keepass1_csv())
    assert table[1][6] == H_K1
    assert table[1][4] == "https://m.example"


def test_lastpass_grouping_is_split_by_backslashes():
    table = credential_table.read_any(".csv", LASTPASS)
    assert table[1][:2] == ["Work", "Email"]
    assert table[4][:2] == ["A", "B / C"]


def test_lastpass_quoted_password_keeps_its_comma_and_quote():
    table = credential_table.read_any(".csv", LASTPASS)
    assert table[3][6] == 'p,w"2'


def test_codewallet_labels_are_recognized_and_others_kept_in_notes():
    table = credential_table.read_any(".txt", CODEWALLET)
    assert table[1][3] == "first note\n  second line\nDate: 2026"
    assert table[1][4:] == ["https://m.example", "alice", H]


def test_codewallet_record_without_category_has_no_category():
    table = credential_table.read_any(".txt", CODEWALLET)
    assert table[2][:3] == ["", "", "Bank"]


def test_1password_pro_keeps_quoted_tab_and_second_password():
    table = credential_table.read_any(".txt", _onepassword_pro())
    assert table[1][3] == "n1\nn2\npw1b"
    assert table[2][3] == "a tab\tinside"


def test_1password_export_skips_trashed_and_archived_items():
    table = credential_table.read_any(".1pux", PUX)
    names = [row[2] for row in table[1:]]
    assert names == ["Mail", "Shop", "Nopass"]


def test_1password_export_takes_the_url_from_the_urls_list():
    table = credential_table.read_any(".1pux", PUX)
    assert table[2][4] == "https://s.example"


def test_1password_csv_uses_the_existing_column_names(
    vault: VaultService, tmp_path: Path
):
    data = _csv(
        [
            ["Title", "Website", "Username", "Password", "Notes"],
            ["Mail", "https://m.example", "alice", H, "note, one"],
            ["Bank", "https://b.example", "bob", "pw2", ""],
        ]
    )
    path = _write(tmp_path / "1password.csv", data)
    import_file(vault, path, FALLBACK)
    assert placed(vault) == [
        (FALLBACK, "", "Bank", "", "https://b.example", "bob", "pw2"),
        (FALLBACK, "", "Mail", "note, one", "https://m.example", "alice", H),
    ]


def test_formulas_from_other_formats_are_stored_as_text(
    vault: VaultService, tmp_path: Path
):
    xml = (
        f'<?xml version="1.0"?><pwlist><pwentry><title>T</title>'
        f"<username>u</username><password>{escape(FORMULA)}</password>"
        "</pwentry></pwlist>"
    ).encode()
    lastpass = _csv([LASTPASS_HEADER, ["", "u", FORMULA, "", "T", "", "0"]])
    files = {
        "formula.xml": xml,
        "formula.csv": lastpass,
        "formula.html": _keeper_html_with(FORMULA),
    }
    for filename, data in files.items():
        path = _write(tmp_path / filename, data)
        import_file(vault, path, FALLBACK)
    passwords = {item[6] for item in placed(vault)}
    assert passwords == {FORMULA}


# Detection -------------------------------------------------------------------


def test_keepass2_without_suffix_is_detected_by_its_declaration():
    assert credential_table.read_any("", KEEPASS2) == (
        credential_table.read_any(".xml", KEEPASS2)
    )


def test_keepass2_without_declaration_or_suffix_is_still_xml():
    data = KEEPASS2.split(b"\n", 1)[1]
    assert credential_table.read_any("", data) == (
        credential_table.read_any(".xml", KEEPASS2)
    )


def test_html_without_suffix_is_detected_by_its_content():
    data = _keeper_html()
    assert credential_table.read_any("", data) == (
        credential_table.read_any(".html", data)
    )


@pytest.mark.parametrize("suffix", ["", ".csv", ".txt"])
def test_utf16_codewallet_is_detected_by_its_byte_order_mark(suffix):
    table = credential_table.read_any(suffix, CODEWALLET)
    assert table == credential_table.read_any(".txt", CODEWALLET)


def test_utf8_codewallet_is_detected_by_its_separators():
    data = _codewallet_text().encode("utf-8")
    table = credential_table.read_any(".txt", data)
    assert table[1][2] == "Mail account"
    assert table[1][6] == H


def test_csv_of_this_program_is_read_as_it_is():
    table = [list(COLUMNS), ["Work", "", "Mail", "", "", "alice", "pw"]]
    assert credential_table.read_any(".csv", csv_bytes(table)) == table


# Security --------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b'<?xml version="1.0"?>\n<!DOCTYPE r [<!ENTITY e "boom">]>\n'
        b"<r><item><title>&e;</title></item></r>",
        b'<?xml version="1.0"?>\n<!DOCTYPE r [<!ENTITY % p "x">]>\n'
        b"<r><item><title>t</title></item></r>",
        b'<?xml version="1.0"?>\n<!DOCTYPE lolz [\n'
        b'  <!ENTITY lol "lol">\n'
        b'  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        b"]>\n<lolz>&lol2;</lolz>",
    ],
    ids=["entity", "parameter-entity", "billion-laughs"],
)
def test_xml_with_entity_declarations_is_refused(data):
    with pytest.raises(ImportFormatError):
        credential_table.read_any(".xml", data)


def test_xml_with_external_dtd_is_refused():
    data = (
        b'<?xml version="1.0"?>\n'
        b'<!DOCTYPE r SYSTEM "http://127.0.0.1:9/evil.dtd">\n'
        b"<r><item><title>a</title><login>b</login><pwd>c</pwd></item></r>"
    )
    with pytest.raises(ImportFormatError):
        credential_table.read_any(".xml", data)


def test_1password_entry_above_the_size_limit_is_refused(monkeypatch):
    monkeypatch.setattr(import_formats, "MAX_ARCHIVE_ENTRY_SIZE", 10)
    with pytest.raises(ImportFormatError):
        import_formats.read_1pux(PUX)


@pytest.mark.parametrize(
    "data",
    [
        _zip({"other.txt": b"{}"}),
        _zip({"export.data": b"[1, 2"}),
        b"not a zip file",
    ],
    ids=["no-export-data", "broken-json", "not-zip"],
)
def test_invalid_1password_export_is_refused(data):
    with pytest.raises(ImportFormatError):
        import_formats.read_1pux(data)


DAMAGED = {
    "empty csv": ("damaged.csv", b""),
    "binary csv": ("damaged.csv", bytes(range(256)) * 4),
    "junk xlsx": ("damaged.xlsx", b"not a workbook"),
    "truncated xml": ("damaged.xml", KEEPASS2[: len(KEEPASS2) // 2]),
    "lone angle bracket": ("damaged.xml", b"<"),
    "truncated npw": ("damaged.npw", b"<root><folder>"),
    "truncated 1pux": ("damaged.1pux", PUX[: len(PUX) // 2]),
    "byte order mark only": ("damaged.txt", "﻿".encode("utf-16")),
    "separators only": ("damaged.txt", b"*" * 40 + b"\n"),
    "unclosed html": ("damaged.html", b"<table><tr><td>"),
}


@pytest.mark.parametrize(
    ("filename", "data"), DAMAGED.values(), ids=list(DAMAGED)
)
def test_damaged_file_is_refused_or_imports_nothing(
    vault: VaultService, tmp_path: Path, filename: str, data: bytes
):
    path = _write(tmp_path / filename, data)
    try:
        report = import_file(vault, path, FALLBACK)
    except ImportFormatError:
        return
    assert report.credentials == 0
    assert placed(vault) == []


def test_file_above_the_size_limit_is_refused(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(credential_table, "MAX_FILE_SIZE", 100)
    path = _write(tmp_path / "big.xml", KEEPASS2)
    with pytest.raises(ImportFormatError):
        credential_table.read_file(path)


# Marks and round trips -------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "rows", "marked"),
    [
        ("a.csv", None, True),
        ("a.CSV", [list(COLUMNS)], True),
        ("a.csv", [list(COLUMNS), ["x"]], True),
        ("a.xlsx", [list(COLUMNS)], False),
        ("a.txt", [list(COLUMNS)], False),
        ("a.tsv", [list(COLUMNS)], False),
        ("a.csv", [LASTPASS_HEADER, ["x"]], False),
        ("a.csv", [["Name", "User name", "Password"]], False),
        ("a.csv", [], False),
    ],
)
def test_is_marked_only_for_this_programs_csv(name, rows, marked):
    assert is_marked(Path(name), rows) is marked


def test_app_export_round_trip_keeps_every_value_exactly(
    vault: VaultService, tmp_path: Path
):
    values = [
        "'=x",
        "=1+1",
        "-2",
        "''-1",
        "it's",
        "a,b;c",
        'say "hi"',
        "Ação ñ ç",
        "line\nbreak",
    ]
    table = [list(COLUMNS)]
    table += [
        ["Work", "", f"Entry {index}", "", "", "ann", value]
        for index, value in enumerate(values)
    ]
    path = _write(tmp_path / "app.csv", csv_bytes(table))
    import_file(vault, path, FALLBACK)
    expected = sorted(
        ("Work", "", f"Entry {index}", "", "", "ann", value)
        for index, value in enumerate(values)
    )
    assert placed(vault) == expected


def test_apostrophe_of_a_lastpass_password_is_kept(
    vault: VaultService, tmp_path: Path
):
    row = ["https://q.example", "quinn", "'=x", "", "Q", "", "0"]
    path = _write(tmp_path / "lastpass.csv", _csv([LASTPASS_HEADER, row]))
    import_file(vault, path, FALLBACK)
    assert placed(vault) == [
        (FALLBACK, "", "Q", "", "https://q.example", "quinn", "'=x")
    ]


# End to end ------------------------------------------------------------------


@pytest.mark.parametrize("name", list(SAMPLES))
def test_import_creates_the_expected_credentials(
    vault: VaultService, tmp_path: Path, name: str
):
    sample = SAMPLES[name]
    path = _write(tmp_path / sample.filename, sample.data)
    report = import_file(vault, path, FALLBACK)
    imported = [row for row in sample.rows if _importable(row)]
    assert placed(vault) == sorted(_expected(row) for row in imported)
    assert report.credentials == len(imported)
    assert [item.name for item in report.imported] == [
        row[2] for row in imported
    ]
    lines = [item.line for item in report.imported]
    assert lines == sorted(lines)
    assert {item.name: item.reason for item in report.skipped} == (
        sample.skipped
    )


@pytest.mark.parametrize("name", list(SAMPLES))
def test_import_report_lists_the_rows_and_never_a_password(
    vault: VaultService, tmp_path: Path, name: str
):
    sample = SAMPLES[name]
    path = _write(tmp_path / sample.filename, sample.data)
    report = import_file(vault, path, FALLBACK)
    report_path = transfer.write_import_report(path, report)
    assert report_path.parent == tmp_path
    text = report_path.read_text(encoding="utf-8")
    for row in sample.rows:
        if _importable(row):
            assert row[2] in text
        if len(row[6]) >= 5:
            assert row[6] not in text
    for skipped in sample.skipped:
        assert skipped in text
