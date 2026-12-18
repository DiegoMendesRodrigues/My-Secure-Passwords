"""Import and export of credentials as CSV and XLSX tables.

These files hold every password in clear text. Both directions are careful
with formulas: a cell that a spreadsheet could run as one is marked on
CSV export, and nothing read from a file is ever evaluated.
"""

import csv
import io
import json
import os
import re
import sys
import unicodedata
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.utils.exceptions import IllegalCharacterError

from my_secure_passwords.core import import_formats, structures
from my_secure_passwords.core.errors import (
    ExportFormatError,
    ImportFormatError,
    ValidationError,
)
from my_secure_passwords.core.vault_service import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    VaultService,
    sort_key,
)
from my_secure_passwords.models.entities import Category, Credential

# The columns every export has had since the first version, and the two
# added with the credential structures (a file without them is still read).
BASE_COLUMNS = (
    "Category",
    "Subcategory",
    "Name",
    "Description",
    "URL",
    "User name",
    "Password",
)
COLUMNS = (*BASE_COLUMNS, "Structure", "Details")
MAX_FILE_SIZE = 32 * 1024 * 1024
# What an XLSX package may expand to (it is a ZIP file).
MAX_EXPANDED_SIZE = 256 * 1024 * 1024
MAX_ROWS = 100_000
# The limit of the text of one XLSX cell.
MAX_CELL_LENGTH = 32767

SKIPPED_NO_NAME = "no_name"
SKIPPED_NO_USERNAME = "no_username"
SKIPPED_NO_PASSWORD = "no_password"
SKIPPED_DUPLICATE = "duplicate"
SKIPPED_INVALID = "invalid"

# Cells starting with one of these may run as a formula in a spreadsheet.
_FORMULA_STARTS = frozenset("=+-@\t\r")

# Names of the columns that the importer recognizes, without accents and
# in lower case. They cover this program and the usual exports of other
# password managers and browsers.
_FIELD_NAMES = {
    "category": {
        "category",
        "folder",
        "group",
        "grouping",
        "categoria",
        "carpeta",
        "grupo",
        "pasta",
    },
    "subcategory": {
        "subcategory",
        "subfolder",
        "subcategoria",
        "subcarpeta",
        "subgrupo",
    },
    "name": {"name", "title", "nome", "nombre", "titulo", "account"},
    "description": {
        "description",
        "notes",
        "extra",
        "note",
        "comments",
        "comment",
        "descricao",
        "descripcion",
        "notas",
        "observacoes",
    },
    "url": {
        "url",
        "website",
        "web site",
        "login uri",
        "login url",
        "address",
        "link",
        "site",
    },
    "username": {
        "user name",
        "username",
        "user",
        "login",
        "login username",
        "login name",
        "usuario",
        "email",
    },
    "password": {
        "password",
        "pass",
        "login password",
        "senha",
        "contrasena",
        "clave",
    },
    "structure": {"structure", "estrutura", "estructura"},
    "details": {"details", "detalhes", "detalles"},
}
_FIELD_OF = {
    name: field_name
    for field_name, names in _FIELD_NAMES.items()
    for name in names
}


FIELDS = tuple(_FIELD_NAMES)
REQUIRED_FIELDS = ("name", "username", "password")
# Rows of a structure without a user name or a password need neither.
_ROW_REQUIRED = {"username", "password"}


@dataclass(frozen=True)
class Skipped:
    """A row that was not imported."""

    line: int
    reason: str
    name: str = ""


@dataclass(frozen=True)
class Imported:
    """A credential that was added, without its password."""

    line: int
    name: str
    category: str
    url: str
    username: str


@dataclass
class ImportReport:
    """What an import did."""

    credentials: int = 0
    categories: int = 0
    imported: list[Imported] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)


# Marking of formulas ---------------------------------------------------------


def mark_formula(value: str) -> str:
    """Prefix a text that a spreadsheet could run as a formula with ``'``.

    A text that starts with quotes followed by such a character is marked
    too, so :func:`unmark_formula` gives back exactly what went in.
    """
    if value.lstrip("'")[:1] in _FORMULA_STARTS:
        return "'" + value
    return value


def unmark_formula(value: str) -> str:
    """Reverse :func:`mark_formula`."""
    if value.startswith("'") and value.lstrip("'")[:1] in _FORMULA_STARTS:
        return value[1:]
    return value


# Export ----------------------------------------------------------------------


def _details_text(fields: dict[str, str]) -> str:
    """Write the fields of a structure as a JSON object, or nothing."""
    kept = {key: value for key, value in fields.items() if value}
    return json.dumps(kept, ensure_ascii=False) if kept else ""


def _details_of(text: str, kind: str) -> dict[str, str]:
    """Read the fields of a structure; unknown or invalid ones are dropped."""
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    allowed = set(structures.field_keys(kind)) - set(structures.CORE_KEYS)
    return {
        key: value
        for key, value in data.items()
        if key in allowed and isinstance(value, str) and value
    }


def export_table(service: VaultService) -> list[list[str]]:
    """Return the header and one row per credential, ordered by place."""
    categories = {item.id: item for item in service.categories()}
    rows = []
    for category in categories.values():
        parent = categories.get(category.parent_id)
        top = parent.name if parent else category.name
        sub = category.name if parent else ""
        for credential in service.credentials(category.id):
            rows.append(
                [
                    top,
                    sub,
                    credential.name,
                    credential.description,
                    credential.url,
                    credential.username,
                    credential.password,
                    credential.kind,
                    _details_text(credential.fields),
                ]
            )
    rows.sort(key=lambda row: [sort_key(cell) for cell in row[:3]])
    return [list(COLUMNS), *rows]


def csv_bytes(table: list[list[str]]) -> bytes:
    """Write a table as CSV, UTF-8 with a mark that Excel understands."""
    text = io.StringIO(newline="")
    writer = csv.writer(text, lineterminator="\r\n")
    header, *rows = table
    writer.writerow(header)
    for row in rows:
        writer.writerow([mark_formula(cell) for cell in row])
    return text.getvalue().encode("utf-8-sig")


def xlsx_bytes(table: list[list[str]]) -> bytes:
    """Write a table as XLSX, every cell as text and never as a formula.

    Raises:
        ExportFormatError: A text is too long or has characters that XLSX
            cannot store.
    """
    carriage, newline = _free_characters(table)
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Credentials"
    try:
        for row_number, row in enumerate(table, start=1):
            for column, text in enumerate(row, start=1):
                if len(text) > MAX_CELL_LENGTH:
                    raise ExportFormatError("a text is too long for XLSX")
                cell = sheet.cell(row=row_number, column=column)
                cell.value = text.replace("\r", carriage).replace(
                    "\n", newline
                )
                cell.data_type = "s"
        buffer = io.BytesIO()
        workbook.save(buffer)
    except IllegalCharacterError:
        raise ExportFormatError(
            "a text has characters XLSX cannot hold"
        ) from None
    return _escape_breaks(buffer.getvalue(), carriage, newline)


def _free_characters(table: list[list[str]]) -> tuple[str, str]:
    """Pick two private-use characters that no cell contains."""
    used = {char for row in table for text in row for char in text}
    free = [
        chr(code) for code in range(0xE000, 0xF8FF) if chr(code) not in used
    ]
    return free[0], free[1]


def _escape_breaks(data: bytes, carriage: str, newline: str) -> bytes:
    """Turn the stand-ins of the line breaks into XML character references.

    openpyxl writes the line breaks as the system does, and an XML reader
    changes a raw CR into a line feed, so a text would not come back as it
    went in. A character reference is read back exactly.
    """
    output = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target,
    ):
        for item in source.infolist():
            content = source.read(item.filename)
            if item.filename.startswith("xl/worksheets/"):
                content = content.replace(
                    carriage.encode("utf-8"), b"&#13;"
                ).replace(newline.encode("utf-8"), b"&#10;")
            target.writestr(item, content)
    return output.getvalue()


def write_private(path: Path, data: bytes) -> None:
    """Write a file that only its owner can read where the system allows.

    The file holds secrets, so it is never created with wider rights.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(data)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def export_file(service: VaultService, path: Path) -> int:
    """Write every credential to ``path``, as XLSX or as CSV by extension.

    Returns:
        The number of credentials written.
    """
    table = export_table(service)
    path = Path(path)
    if path.suffix.lower() == ".xlsx":
        data = xlsx_bytes(table)
    else:
        data = csv_bytes(table)
    write_private(path, data)
    return len(table) - 1


# Import ----------------------------------------------------------------------


def _decode(data: bytes) -> str:
    """Decode text exported by a program, which may not use UTF-8."""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def read_csv(data: bytes) -> list[list[str]]:
    """Read a CSV file; the delimiter is taken from its first line."""
    text = _decode(data)
    first_line = text.split("\n", 1)[0]
    delimiter = max(",;\t", key=first_line.count)
    if first_line.count(delimiter) == 0:
        delimiter = ","
    try:
        rows = list(
            csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
        )
    except csv.Error:
        raise ImportFormatError("the CSV file is not valid") from None
    return rows


def read_xlsx(data: bytes) -> list[list[str]]:
    """Read the first sheet of an XLSX file as text, evaluating nothing."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            # A small file can expand into gigabytes (a "zip bomb").
            if (
                sum(item.file_size for item in package.infolist())
                > MAX_EXPANDED_SIZE
            ):
                raise ImportFormatError("the XLSX file is too large")
        workbook = load_workbook(io.BytesIO(data), read_only=True)
    except ImportFormatError:
        raise
    except (zipfile.BadZipFile, KeyError, ValueError, OSError):
        raise ImportFormatError("the XLSX file is not valid") from None
    except Exception:
        # openpyxl raises many kinds of errors for a damaged file.
        raise ImportFormatError("the XLSX file is not valid") from None
    try:
        sheet = workbook.worksheets[0]
        rows = []
        for values in sheet.iter_rows(values_only=True):
            rows.append(["" if cell is None else str(cell) for cell in values])
            if len(rows) > MAX_ROWS + 1:
                raise ImportFormatError("the file has too many rows")
    finally:
        workbook.close()
    return rows


def read_file(path: Path) -> list[list[str]]:
    """Read a CSV or XLSX file into rows of text.

    Raises:
        ImportFormatError: The file is too large or cannot be read.
    """
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            raise ImportFormatError("the file is too large")
        data = path.read_bytes()
    except OSError:
        raise ImportFormatError("the file cannot be read") from None
    return read_any(path.suffix.lower(), data)


def read_file_marked(path: Path) -> tuple[list[list[str]], bool]:
    """Read a file and tell whether its cells may carry the formula mark.

    Only a CSV that this program exported does: the mark is removed from
    its cells on import, and never from the passwords of other programs.
    """
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            raise ImportFormatError("the file is too large")
        data = path.read_bytes()
    except OSError:
        raise ImportFormatError("the file cannot be read") from None
    rows, generic = _read(path.suffix.lower(), data)
    marked = (
        generic
        and path.suffix.lower() == ".csv"
        and bool(rows)
        and rows[0][: len(BASE_COLUMNS)] == list(BASE_COLUMNS)
    )
    return rows, marked


def read_any(suffix: str, data: bytes) -> list[list[str]]:
    """Read the data of a file as a table, recognizing its format.

    CSV and XLSX in this program's layout, and the exports of other
    password managers (see ``import_formats``), are accepted.

    Raises:
        ImportFormatError: The format is not recognized or the data is not
            valid.
    """
    return _read(suffix, data)[0]


_HTML_STARTS = (b"<html", b"<!doctype html", b"<table", b"<head", b"<body")


def _read(suffix: str, data: bytes) -> tuple[list[list[str]], bool]:
    """Read a table; the flag tells that the file is a plain CSV."""
    if suffix == ".xlsx":
        return read_xlsx(data), False
    if suffix == ".1pux":
        return import_formats.read_1pux(data), False
    head = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n")
    is_html = head[:1] == b"<" and head.lower().startswith(_HTML_STARTS)
    if suffix in (".html", ".htm") or is_html:
        return import_formats.read_keeper_html(data), False
    if suffix in (".xml", ".npw") or head[:1] == b"<":
        return import_formats.read_xml(data), False
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or _looks_like_codewallet(data):
        return import_formats.read_codewallet(data), False
    rows = read_csv(data)
    if not rows:
        return rows, True
    if import_formats.is_keepass1_csv(rows):
        text = import_formats.decode_text(data)
        return (
            import_formats.keepass1_csv_table(
                import_formats.parse_keepass1_csv(text)
            ),
            False,
        )
    if import_formats.is_lastpass(rows[0]):
        return import_formats.read_lastpass(rows), False
    tabs = data[:4096].count(b"\t") > data[:4096].count(b",")
    if (
        tabs
        and "password" not in detect_columns(rows[0])
        and import_formats.is_1password_pro(rows)
    ):
        return import_formats.read_1password_pro(rows), False
    return rows, True


def _looks_like_codewallet(data: bytes) -> bool:
    """Tell whether text has the record separators of CodeWallet."""
    text = import_formats.decode_text(data[:4096])
    return re.search(r"^[*\-]{8,}\s*$", text, re.M) is not None and (
        re.search(r"^[^:\n,;\t]{1,40}: ", text, re.M) is not None
    )


def _normalize(header: str) -> str:
    """Compare column names ignoring case, accents and separators."""
    plain = unicodedata.normalize("NFKD", header.strip().casefold())
    plain = "".join(c for c in plain if not unicodedata.combining(c))
    return re.sub(r"[\s_\-]+", " ", plain)


def detect_columns(header: list[str]) -> dict[str, int]:
    """Guess which column of a file holds each field of a credential.

    Returns:
        The index of the first column recognized for each field; the
        fields without a column are missing.
    """
    found: dict[str, int] = {}
    for index, title in enumerate(header):
        name = _FIELD_OF.get(_normalize(title))
        if name is not None and name not in found:
            found[name] = index
    return found


def check_mapping(mapping: dict[str, int], width: int) -> None:
    """Check that a mapping gives a column to every required field.

    Raises:
        ImportFormatError: A required field has no column, or a column is
            outside the table.
    """
    if any(name not in mapping for name in REQUIRED_FIELDS):
        raise ImportFormatError("the columns are not recognized")
    if any(not 0 <= index < width for index in mapping.values()):
        raise ImportFormatError("the columns are not recognized")


def map_columns(header: list[str]) -> dict[str, int]:
    """Match the columns of a file to the fields of a credential.

    Raises:
        ImportFormatError: There is no column for the name, the user name
            or the password.
    """
    found = detect_columns(header)
    check_mapping(found, len(header))
    return found


def import_rows(
    service: VaultService,
    rows: list[list[str]],
    fallback_category: str,
    marked: bool = True,
    mapping: dict[str, int] | None = None,
    fallback_id: uuid.UUID | None = None,
) -> ImportReport:
    """Add the credentials of a table to the vault.

    Existing categories are reused by name. Credentials already in the
    vault are never changed, and a credential that is already in its
    category (same name, URL, user name and password) is skipped, so the
    same file can be imported twice. Rows need a name, a user name and a
    password; the URL is optional.

    Args:
        service: The unlocked vault.
        rows: The header followed by the data rows.
        fallback_category: Name of the category, created if missing, for
            rows that have none.
        marked: Whether the cells may carry the formula mark; CSV files
            written by this program do, XLSX files never do.
        mapping: The column of each field; guessed from the header if
            omitted.
        fallback_id: An existing category for the rows that have none,
            instead of ``fallback_category``.

    Raises:
        ImportFormatError: The columns are not recognized.
    """
    if not rows:
        raise ImportFormatError("the file is empty")
    columns = map_columns(rows[0]) if mapping is None else mapping
    check_mapping(columns, max(len(row) for row in rows))
    if len(rows) - 1 > MAX_ROWS:
        raise ImportFormatError("the file has too many rows")
    categories = _CategoryIndex(service, fallback_category, fallback_id)
    report = ImportReport()
    existing = {
        _fingerprint(item.category_id, item)
        for category in service.categories()
        for item in service.credentials(category.id)
    }
    for line, row in enumerate(rows[1:], start=2):
        if not any(cell.strip() for cell in row):
            continue

        def cell(name: str, row: list[str] = row) -> str:
            index = columns.get(name)
            if index is None or index >= len(row):
                return ""
            return unmark_formula(row[index]) if marked else row[index]

        name = cell("name").strip()
        username = cell("username")
        password = cell("password")
        url = cell("url").strip()
        kind = cell("structure").strip()
        if not structures.is_known(kind):
            kind = structures.DEFAULT_KIND
        details = _details_of(cell("details"), kind)
        needed = {
            field.key
            for field in structures.structure(kind).fields
            if field.required
        } & _ROW_REQUIRED
        # The same fields are required when a credential is edited.
        reason = (
            SKIPPED_NO_NAME
            if not name
            else SKIPPED_NO_USERNAME
            if "username" in needed and not username.strip()
            else SKIPPED_NO_PASSWORD
            if "password" in needed and not password
            else None
        )
        if reason:
            report.skipped.append(Skipped(line, reason, name))
            continue
        try:
            category = categories.find(
                cell("category").strip(), cell("subcategory").strip(), report
            )
            fingerprint = (
                category.id,
                name,
                url,
                username,
                password,
                kind,
                tuple(sorted(details.items())),
            )
            if fingerprint in existing:
                report.skipped.append(Skipped(line, SKIPPED_DUPLICATE, name))
                continue
            service.add_credential(
                category.id,
                name,
                DEFAULT_CREDENTIAL_ICON,
                description=cell("description"),
                url=url,
                username=username,
                password=password,
                kind=kind,
                fields=details,
            )
            existing.add(fingerprint)
        except ValidationError:
            report.skipped.append(Skipped(line, SKIPPED_INVALID, name))
            continue
        report.credentials += 1
        report.imported.append(
            Imported(line, name, categories.path(category), url, username)
        )
    return report


def _fingerprint(category_id: object, item: Credential) -> tuple:
    """Identify a credential for the check of duplicates."""
    return (
        category_id,
        item.name,
        item.url,
        item.username,
        item.password,
        item.kind,
        tuple(sorted((k, v) for k, v in item.fields.items() if v)),
    )


def is_marked(path: Path, rows: list[list[str]] | None = None) -> bool:
    """Tell whether a file may carry the formula mark.

    Only a CSV that this program wrote does; with ``rows`` given, the
    header must also be the one of the export, so that the passwords of a
    file from another program are never changed.
    """
    if Path(path).suffix.lower() != ".csv":
        return False
    return rows is None or (
        bool(rows) and rows[0][: len(BASE_COLUMNS)] == list(BASE_COLUMNS)
    )


def import_file(
    service: VaultService, path: Path, fallback_category: str
) -> ImportReport:
    """Read a CSV or XLSX file and add its credentials to the vault."""
    rows, marked = read_file_marked(path)
    return import_rows(service, rows, fallback_category, marked=marked)


class _CategoryIndex:
    """Find or create the categories that the rows name."""

    def __init__(
        self,
        service: VaultService,
        fallback: str,
        fallback_id: uuid.UUID | None = None,
    ) -> None:
        self._service = service
        self._fallback = fallback
        self._fallback_id = fallback_id
        self._names = {item.id: item for item in service.categories()}
        self._known: dict[tuple[object, str], Category] = {}
        for category in service.categories():
            self._known[(category.parent_id, category.name.casefold())] = (
                category
            )

    def find(self, top: str, sub: str, report: ImportReport) -> Category:
        """Return the category of a row, creating what is missing."""
        if not top:
            # Rows without a category go straight to the fallback one.
            if self._fallback_id is not None:
                return self._names[self._fallback_id]
            return self._get(None, self._fallback, report)
        parent = self._get(None, top, report)
        if sub:
            return self._get(parent.id, sub, report)
        return parent

    def _get(
        self, parent_id: object, name: str, report: ImportReport
    ) -> Category:
        key = (parent_id, name.casefold())
        if key not in self._known:
            created = self._service.add_category(
                name, DEFAULT_CATEGORY_ICON, parent_id
            )
            self._known[key] = created
            self._names[created.id] = created
            report.categories += 1
        return self._known[key]

    def path(self, category: Category) -> str:
        """Return the name of a category, with its parent when it has one."""
        parent = self._names.get(category.parent_id)
        if parent is None:
            return category.name
        return f"{parent.name} / {category.name}"
