"""Readers for the export files of other password managers.

Every reader turns a file into the table of ``credential_table`` (a header
with the columns of the application followed by one row per credential), so
that the mapping window and the import work the same for every format.

Supported: KeePass 1.x (XML and CSV), KeePass 2.x (XML), KeePassX (XML),
nPassword (``.npw``), 1Password (``.1pux`` and CSV), 1Password Pro (tab
separated), LastPass (CSV), Passphrase Keeper (HTML), CodeWallet (TXT) and
any other XML with entries. Files are only read as data: nothing in them is
executed, external XML entities are refused and sizes are limited.
"""

import io
import json
import re
import zipfile
from html.parser import HTMLParser
from xml.etree import ElementTree

from my_secure_passwords.core.errors import ImportFormatError

COLUMNS = (
    "Category",
    "Subcategory",
    "Name",
    "Description",
    "URL",
    "User name",
    "Password",
)
# The tree has two levels, so deeper groups are joined into the second.
_JOIN = " / "
MAX_ARCHIVE_ENTRY_SIZE = 64 * 1024 * 1024


def _row(
    path: list[str],
    name: str,
    description: str,
    url: str,
    username: str,
    password: str,
) -> list[str]:
    """Build a table row from a group path (a list of group names)."""
    names = [part.strip() for part in path if part and part.strip()]
    category = names[0] if names else ""
    subcategory = _JOIN.join(names[1:])
    return [category, subcategory, name, description, url, username, password]


def _table(rows: list[list[str]]) -> list[list[str]]:
    return [list(COLUMNS), *rows]


# Text and XML helpers -------------------------------------------------------


def decode_text(data: bytes) -> str:
    """Decode a text file: UTF-16 or UTF-8 with a mark, UTF-8 or cp1252."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


_BARE_AMPERSAND = re.compile(
    rb"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)"
)


def xml_root(data: bytes) -> ElementTree.Element:
    """Parse XML that comes from outside.

    Entity declarations are refused, which stops entity expansion attacks;
    Python never loads external entities. A bare ``&`` and a file in the
    ANSI code page are tolerated, as some programs write them.

    Raises:
        ImportFormatError: The data is not usable XML.
    """
    if b"<!ENTITY" in data or re.search(
        rb"<!DOCTYPE[^>\[]*\b(?:SYSTEM|PUBLIC)\b", data, re.I
    ):
        raise ImportFormatError("the XML file declares entities")
    data = _BARE_AMPERSAND.sub(b"&amp;", data)
    try:
        return ElementTree.fromstring(data)
    except ElementTree.ParseError:
        pass
    text = data.decode("cp1252", errors="replace")
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        return ElementTree.fromstring(text)
    except ElementTree.ParseError:
        raise ImportFormatError("the XML file is not valid") from None


def _text(element: ElementTree.Element | None) -> str:
    """Return the text of an element; ``<br/>`` becomes a line break."""
    if element is None:
        return ""
    parts = [element.text or ""]
    for child in element:
        parts.append("\n" if _local(child.tag) == "br" else _text(child))
        parts.append(child.tail or "")
    return "".join(parts)


def _local(tag: str) -> str:
    """Return a tag name without its namespace, in lower case."""
    return tag.rsplit("}", 1)[-1].lower()


def _child(
    element: ElementTree.Element, name: str
) -> ElementTree.Element | None:
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _children(element: ElementTree.Element, name: str) -> list:
    return [child for child in element if _local(child.tag) == name]


def _child_text(element: ElementTree.Element, name: str) -> str:
    return _text(_child(element, name))


# KeePass 2.x ----------------------------------------------------------------


def read_keepass2_xml(root: ElementTree.Element) -> list[list[str]]:
    """Read the XML export of KeePass 2.x, with nested groups."""
    meta = _child(root, "meta")
    recycle = _child_text(meta, "recyclebinuuid") if meta is not None else ""
    rows: list[list[str]] = []

    def walk(group: ElementTree.Element, path: list[str]) -> None:
        if recycle and _child_text(group, "uuid") == recycle:
            return
        for entry in _children(group, "entry"):
            fields = {}
            for item in _children(entry, "string"):
                fields[_child_text(item, "key")] = _child_text(item, "value")
            rows.append(
                _row(
                    path,
                    fields.get("Title", ""),
                    fields.get("Notes", ""),
                    fields.get("URL", ""),
                    fields.get("UserName", ""),
                    fields.get("Password", ""),
                )
            )
        for sub in _children(group, "group"):
            walk(sub, [*path, _child_text(sub, "name")])

    top = _child(root, "root")
    # The groups under it are the categories; the database group itself is
    # not one, so its own entries have no category.
    for group in _children(top, "group") if top is not None else []:
        walk(group, [])
    return _table(rows)


# KeePass 1.x ----------------------------------------------------------------


def read_keepass1_xml(root: ElementTree.Element) -> list[list[str]]:
    """Read the XML export of KeePass 1.x (``pwlist``)."""
    rows = []
    for entry in _children(root, "pwentry"):
        group = _child(entry, "group")
        path: list[str] = []
        if group is not None:
            tree = group.get("tree") or ""
            path = [part for part in tree.split("\\") if part]
            path.append(_text(group))
        rows.append(
            _row(
                path,
                _child_text(entry, "title"),
                _child_text(entry, "notes"),
                _child_text(entry, "url"),
                _child_text(entry, "username"),
                _child_text(entry, "password"),
            )
        )
    return _table(rows)


_KEEPASS1_HEADER = [
    "account",
    "login name",
    "password",
    "web site",
    "comments",
]


def is_keepass1_csv(rows: list[list[str]]) -> bool:
    """Tell whether the first row is the header of a KeePass 1.x CSV."""
    return [cell.strip().casefold() for cell in rows[0]] == _KEEPASS1_HEADER


def parse_keepass1_csv(text: str) -> list[list[str]]:
    """Read the CSV of KeePass 1.x, which escapes quotes with a backslash."""
    rows: list[list[str]] = []
    row: list[str] = []
    field: list[str] = []
    quoted = False
    index = 0
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\" and index + 1 < len(text):
                field.append(text[index + 1])
                index += 1
            elif char == '"':
                quoted = False
            else:
                field.append(char)
        elif char == '"':
            quoted = True
        elif char == ",":
            row.append("".join(field))
            field = []
        elif char in "\r\n":
            if char == "\r" and text[index + 1 : index + 2] == "\n":
                index += 1
            row.append("".join(field))
            field = []
            if any(cell for cell in row):
                rows.append(row)
            row = []
        else:
            field.append(char)
        index += 1
    if field or row:
        row.append("".join(field))
        rows.append(row)
    return rows


def keepass1_csv_table(rows: list[list[str]]) -> list[list[str]]:
    """Convert the rows of a KeePass 1.x CSV (which has no groups)."""
    out = []
    for row in rows[1:]:
        account, login, password, site, comments = _pad(row, 5)[:5]
        out.append(_row([], account, comments, site, login, password))
    return _table(out)


def _pad(row: list[str], size: int) -> list[str]:
    return [*row, *[""] * (size - len(row))]


# KeePassX -------------------------------------------------------------------


def read_keepassx_xml(root: ElementTree.Element) -> list[list[str]]:
    """Read the XML export of KeePassX (``database`` with groups)."""
    rows: list[list[str]] = []

    def walk(group: ElementTree.Element, path: list[str]) -> None:
        for entry in _children(group, "entry"):
            rows.append(
                _row(
                    path,
                    _child_text(entry, "title"),
                    _child_text(entry, "comment"),
                    _child_text(entry, "url"),
                    _child_text(entry, "username"),
                    _child_text(entry, "password"),
                )
            )
        for sub in _children(group, "group"):
            walk(sub, [*path, _child_text(sub, "title")])

    for group in _children(root, "group"):
        walk(group, [_child_text(group, "title")])
    return _table(rows)


# nPassword ------------------------------------------------------------------


def read_npassword(root: ElementTree.Element) -> list[list[str]]:
    """Read an nPassword ``.npw`` file: nested folders and records."""
    rows: list[list[str]] = []

    def walk(parent: ElementTree.Element, path: list[str]) -> None:
        for node in parent:
            tag = _local(node.tag)
            if tag == "folder":
                walk(node, [*path, (node.text or "").strip()])
            elif tag == "record":
                extra = _child_text(node, "additional")
                notes = _child_text(node, "comments")
                if extra:
                    notes = f"{notes}\n{extra}".strip()
                rows.append(
                    _row(
                        path,
                        (node.text or "").strip(),
                        notes,
                        _child_text(node, "link"),
                        _child_text(node, "login"),
                        _child_text(node, "pass"),
                    )
                )

    walk(root, [])
    return _table(rows)


# Other XML ------------------------------------------------------------------


_GENERIC = {
    "name": {"name", "title", "label", "account"},
    "username": {"username", "user", "login", "userid", "user_name"},
    "password": {"password", "pass", "pwd", "secret"},
    "url": {"url", "link", "website", "site", "uri", "address"},
    "description": {"notes", "note", "comment", "comments", "description"},
}


def read_generic_xml(root: ElementTree.Element) -> list[list[str]]:
    """Read any XML whose entries have child elements named like fields.

    The name of the closest parent that has a ``name`` or ``title``
    attribute or child is used as the category.
    """
    rows: list[list[str]] = []

    def fields_of(node: ElementTree.Element) -> dict[str, str]:
        found: dict[str, str] = {}
        for child in node:
            tag = _local(child.tag)
            for field, names in _GENERIC.items():
                if tag in names and field not in found:
                    found[field] = _text(child)
        return found

    def walk(node: ElementTree.Element, path: list[str]) -> None:
        found = fields_of(node)
        if "password" in found and ("name" in found or "username" in found):
            rows.append(
                _row(
                    path,
                    found.get("name", ""),
                    found.get("description", ""),
                    found.get("url", ""),
                    found.get("username", ""),
                    found["password"],
                )
            )
            return
        label = node.get("name") or node.get("title") or ""
        for child in node:
            walk(child, [*path, label] if label else path)

    walk(root, [])
    return _table(rows)


def read_xml(data: bytes) -> list[list[str]]:
    """Read an XML export, recognizing the program that wrote it."""
    root = xml_root(data)
    kind = _local(root.tag)
    if kind == "keepassfile":
        return read_keepass2_xml(root)
    if kind == "pwlist":
        return read_keepass1_xml(root)
    if kind == "database":
        return read_keepassx_xml(root)
    if any(_local(child.tag) in ("folder", "record") for child in root):
        return read_npassword(root)
    return read_generic_xml(root)


# 1Password ------------------------------------------------------------------


def read_1pux(data: bytes) -> list[list[str]]:
    """Read a 1Password ``.1pux`` export (a ZIP with ``export.data``)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo("export.data")
            if info.file_size > MAX_ARCHIVE_ENTRY_SIZE:
                raise ImportFormatError("the 1Password export is too large")
            # Read at most the limit, whatever the header of the entry says.
            with archive.open(info) as entry:
                content = entry.read(MAX_ARCHIVE_ENTRY_SIZE + 1)
            if len(content) > MAX_ARCHIVE_ENTRY_SIZE:
                raise ImportFormatError("the 1Password export is too large")
        document = json.loads(content.decode("utf-8"))
        rows: list[list[str]] = []
        for account in document["accounts"]:
            for vault in account["vaults"]:
                name = str(vault.get("attrs", {}).get("name", ""))
                for item in vault.get("items", []):
                    if item.get("trashed") or item.get("state") == "archived":
                        continue
                    rows.append(_pux_item(name, item))
        return _table(rows)
    except (
        zipfile.BadZipFile,
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
    ):
        raise ImportFormatError("the 1Password export is not valid") from None


def _pux_item(vault: str, item: dict) -> list[str]:
    overview = item.get("overview", {})
    details = item.get("details", {})
    username = password = ""
    for field in details.get("loginFields", []):
        if field.get("designation") == "username":
            username = str(field.get("value", ""))
        elif field.get("designation") == "password":
            password = str(field.get("value", ""))
    password = password or str(details.get("password", ""))
    url = str(overview.get("url", ""))
    if not url and overview.get("urls"):
        url = str(overview["urls"][0].get("url", ""))
    return _row(
        [vault],
        str(overview.get("title", "")),
        str(details.get("notesPlain", "")),
        url,
        username,
        password,
    )


def read_1password_pro(rows: list[list[str]]) -> list[list[str]]:
    """Convert a 1Password Pro export (tab separated, 10 or 11 columns).

    The 11-column layout is: unused, title, user, password, URL, date,
    notes, second password, expiry, category, custom fields; the 10-column
    one has no first column.
    """
    out = []
    for row in rows:
        shift = 1 if len(row) >= 11 else 0
        cells = _pad(row, 10 + shift)[shift:]
        notes = cells[5].replace("\\r", "").replace("\\n", "\n")
        if cells[6]:
            notes = f"{notes}\n{cells[6]}".strip()
        out.append(
            _row([cells[8]], cells[0], notes, cells[3], cells[1], cells[2])
        )
    return _table(out)


def is_1password_pro(rows: list[list[str]]) -> bool:
    """Tell whether tab separated rows have the layout of 1Password Pro."""
    return bool(rows) and all(len(row) in (10, 11) for row in rows)


# LastPass -------------------------------------------------------------------


def is_lastpass(header: list[str]) -> bool:
    """Tell whether a CSV header is the one of LastPass."""
    names = {cell.strip().casefold() for cell in header}
    return {
        "url",
        "username",
        "password",
        "extra",
        "name",
        "grouping",
    } <= names


def read_lastpass(rows: list[list[str]]) -> list[list[str]]:
    """Convert LastPass rows; ``grouping`` is a path with backslashes."""
    index = {cell.strip().casefold(): i for i, cell in enumerate(rows[0])}

    def get(row: list[str], name: str) -> str:
        position = index.get(name)
        return (
            row[position]
            if position is not None and position < len(row)
            else ""
        )

    out = []
    for row in rows[1:]:
        if not any(cell.strip() for cell in row):
            continue
        out.append(
            _row(
                get(row, "grouping").split("\\"),
                get(row, "name"),
                get(row, "extra"),
                get(row, "url"),
                get(row, "username"),
                get(row, "password"),
            )
        )
    return _table(out)


# Passphrase Keeper (HTML) ---------------------------------------------------


class _Cells(HTMLParser):
    """Collect the text of the cells of every table row."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[list[str]] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "tr":
            self.rows.append([])
        elif tag == "td":
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag == "td" and self._cell is not None:
            if not self.rows:
                self.rows.append([])
            self.rows[-1].append("".join(self._cell).strip())
            self._cell = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data.replace("\r", "").replace("\n", ""))


def read_keeper_html(data: bytes) -> list[list[str]]:
    """Read the HTML export of Passphrase Keeper.

    Each row has a leading cell and then title, user name, password, URL,
    notes and date; the first row is a header.
    """
    parser = _Cells()
    parser.feed(decode_text(data))
    rows = [row for row in parser.rows if len(row) >= 6][1:]
    return _table(
        [_row([], row[1], row[5], row[4], row[2], row[3]) for row in rows]
    )


# CodeWallet TXT -------------------------------------------------------------


_SEPARATOR = re.compile(r"^[\s*\-=_]{6,}$")
_FIELD_LINE = re.compile(r"^([^:\n]{1,60}):[ \t]?(.*)$")
_LABELS = {
    "category": {"category", "folder", "group", "type"},
    "username": {
        "user name",
        "username",
        "user id",
        "userid",
        "user",
        "login",
        "login name",
        "account",
        "account name",
        "member name",
        "email",
    },
    "password": {"password", "pass", "passcode", "pin", "pass word"},
    "url": {"url", "web site", "website", "web address", "site", "link"},
    "description": {"notes", "note", "comments", "comment", "memo"},
}


def read_codewallet(data: bytes) -> list[list[str]]:
    """Read a CodeWallet TXT export.

    Records are separated by lines of asterisks and dashes: a block with
    the title, then a block of ``Label: value`` lines (a line without a
    label continues the previous value). Labels that are not recognized
    are kept in the description.
    """
    blocks: list[list[str]] = [[]]
    for line in decode_text(data).splitlines():
        if _SEPARATOR.match(line) and re.search(r"[*\-=_]", line):
            if blocks[-1]:
                blocks.append([])
        else:
            blocks[-1].append(line)
    blocks = [[line for line in block] for block in blocks if any(block)]
    rows = []
    title = ""
    for block in blocks:
        fields = _codewallet_fields(block)
        if fields is None:
            title = " ".join(line.strip() for line in block if line.strip())
            continue
        rows.append(_codewallet_row(title, fields))
        title = ""
    return _table(rows)


def _codewallet_fields(block: list[str]) -> list[tuple[str, str]] | None:
    """Split a block into ``(label, value)``; ``None`` if it is a title."""
    fields: list[tuple[str, str]] = []
    for line in block:
        match = _FIELD_LINE.match(line)
        if match:
            fields.append((match.group(1).strip(), match.group(2)))
        elif fields:
            label, value = fields[-1]
            fields[-1] = (label, f"{value}\n{line}")
    return fields or None


def _codewallet_row(title: str, fields: list[tuple[str, str]]) -> list[str]:
    values = {"category": "", "username": "", "password": "", "url": ""}
    notes: list[str] = []
    for label, value in fields:
        key = label.casefold()
        for name, labels in _LABELS.items():
            if (
                key in labels
                and not values.get(name)
                and name != "description"
            ):
                values[name] = value.strip()
                break
        else:
            notes.append(
                f"{label}: {value}".strip()
                if key not in _LABELS["description"]
                else value
            )
    return _row(
        [values["category"]],
        title,
        "\n".join(note for note in notes if note),
        values["url"],
        values["username"],
        values["password"],
    )
