"""Turn office documents into something the viewer can show (no GUI).

Word (.docx), PowerPoint (.pptx) and OpenDocument text (.odt) become a small
HTML subset plus their pictures; Excel (.xlsx) and CSV become rows. The files
are only read, never run: no macro, link or external resource is followed.
The legacy binary formats (.doc, .xls, .ppt) are not supported.
"""

import csv
import html
import io
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from posixpath import dirname, join, normpath
from xml.etree import ElementTree as ET

MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 96 * 1024 * 1024
MAX_IMAGES = 200
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_ROWS = 2000
MAX_COLUMNS = 100
MAX_SHEETS = 20

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_TEXT = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
_TABLE = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"
_DRAW = "{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}"
_STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"
_FO = "{urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0}"
_XLINK = "{http://www.w3.org/1999/xlink}"

_EXTENSIONS = {
    ".docx": "docx",
    ".pptx": "pptx",
    ".odt": "odt",
    ".xlsx": "xlsx",
    ".csv": "csv",
    ".pdf": "pdf",
    ".md": "markdown",
    ".markdown": "markdown",
    ".txt": "text",
    ".jpg": "image",
    ".jpeg": "image",
    ".png": "image",
    ".gif": "image",
    ".tif": "image",
    ".tiff": "image",
}
_ZIP_KINDS = ("docx", "pptx", "odt", "xlsx")


class PreviewError(Exception):
    """The document could not be read."""


@dataclass
class HtmlDocument:
    """A document as HTML, with the pictures its ``<img>`` tags name."""

    html: str
    images: dict[str, bytes] = field(default_factory=dict)


@dataclass
class Sheet:
    """A table: a name, its rows and whether some rows were left out."""

    name: str
    rows: list[list[str]]
    truncated: bool = False


def kind_of(name: str) -> str | None:
    """Return the kind of document a file name says, or None if unknown."""
    dot = name.rfind(".")
    return _EXTENSIONS.get(name[dot:].lower()) if dot >= 0 else None


def looks_valid(kind: str, data: bytes) -> bool:
    """Cheap signature check, so a wrong file name does not enable View."""
    if kind in _ZIP_KINDS:
        return data[:2] == b"PK"
    if kind == "pdf":
        return b"%PDF-" in data[:1024]
    return True


# Reading the package


def _open_zip(data: bytes) -> zipfile.ZipFile:
    """Open a zip package, refusing the ones that would expand too much."""
    try:
        package = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        raise PreviewError("not a valid document") from error
    if sum(info.file_size for info in package.infolist()) > MAX_TOTAL_BYTES:
        raise PreviewError("document too large when expanded")
    return package


def _member(package: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """Read one file of the package, never more than ``limit`` bytes."""
    try:
        with package.open(name) as source:
            content = source.read(limit + 1)
    except (KeyError, zipfile.BadZipFile, RuntimeError, OSError) as error:
        raise PreviewError(f"{name} is missing") from error
    if len(content) > limit:
        raise PreviewError(f"{name} is too large")
    return content


def _xml(package: zipfile.ZipFile, name: str) -> ET.Element:
    """Parse an XML part; documents with DTDs or entities are refused."""
    content = _member(package, name, MAX_MEMBER_BYTES)
    if b"<!DOCTYPE" in content[:4096] or b"<!ENTITY" in content[:65536]:
        raise PreviewError("unsafe XML")
    try:
        # DTDs and entities were refused above, so this is safe.
        return ET.fromstring(content)  # nosec B314
    except ET.ParseError as error:
        raise PreviewError(f"{name} is damaged") from error


def _relations(package: zipfile.ZipFile, part: str) -> dict[str, str]:
    """Map relationship ids of a part to the paths they point to."""
    folder, base = dirname(part), part.rsplit("/", 1)[-1]
    path = join(folder, "_rels", f"{base}.rels")
    try:
        root = _xml(package, path)
    except PreviewError:
        return {}
    result = {}
    for rel in root.iter(f"{_REL}Relationship"):
        if rel.get("TargetMode") == "External":
            continue
        target = rel.get("Target", "")
        if target.startswith("/"):
            full = target.lstrip("/")
        else:
            full = normpath(join(folder, target)).replace("\\", "/")
        result[rel.get("Id", "")] = full
    return result


class _Pictures:
    """Collect the pictures of a document under short generated names."""

    def __init__(self, package: zipfile.ZipFile) -> None:
        self._package = package
        self.images: dict[str, bytes] = {}
        self._names: dict[str, str] = {}

    def tag(self, path: str | None) -> str:
        """Return an ``<img>`` tag for a path in the package, or ''."""
        if not path or len(self.images) >= MAX_IMAGES:
            return ""
        if path not in self._names:
            try:
                content = _member(self._package, path, MAX_IMAGE_BYTES)
            except PreviewError:
                return ""
            self._names[path] = f"image{len(self.images)}"
            self.images[self._names[path]] = content
        return f'<img src="{self._names[path]}">'


def _esc(text: str | None) -> str:
    return html.escape(text or "", quote=False)


def _page(body: list[str], pictures: _Pictures) -> HtmlDocument:
    return HtmlDocument("".join(body), pictures.images)


def _table(rows: list[list[str]]) -> str:
    lines = ['<table border="1" cellspacing="0" cellpadding="4">']
    for row in rows:
        cells = "".join(f"<td>{cell}</td>" for cell in row)
        lines.append(f"<tr>{cells}</tr>")
    lines.append("</table>")
    return "".join(lines)


# Word


def _on(properties: ET.Element | None, tag: str) -> bool:
    """Tell whether a Word on/off property (bold, italic...) is set."""
    if properties is None:
        return False
    element = properties.find(f"{_W}{tag}")
    if element is None:
        return False
    return element.get(f"{_W}val", "true") not in ("0", "false", "off")


def _docx_run(run: ET.Element, rels: dict, pictures: _Pictures) -> str:
    parts = []
    for child in run:
        if child.tag == f"{_W}t":
            parts.append(_esc(child.text))
        elif child.tag == f"{_W}tab":
            parts.append("&nbsp;" * 4)
        elif child.tag in (f"{_W}br", f"{_W}cr"):
            parts.append("<br>")
        elif child.tag in (f"{_W}drawing", f"{_W}pict"):
            for blip in child.iter(f"{_A}blip"):
                parts.append(pictures.tag(rels.get(blip.get(f"{_R}embed"))))
    text = "".join(parts)
    props = run.find(f"{_W}rPr")
    if not text:
        return ""
    if _on(props, "b"):
        text = f"<b>{text}</b>"
    if _on(props, "i"):
        text = f"<i>{text}</i>"
    if props is not None and props.find(f"{_W}u") is not None:
        if props.find(f"{_W}u").get(f"{_W}val") not in (None, "none"):
            text = f"<u>{text}</u>"
    return text


def _docx_paragraph(para: ET.Element, rels: dict, pictures: _Pictures) -> str:
    inner = "".join(
        _docx_run(run, rels, pictures) for run in para.iter(f"{_W}r")
    )
    props = para.find(f"{_W}pPr")
    style = ""
    if props is not None:
        style_element = props.find(f"{_W}pStyle")
        if style_element is not None:
            style = (style_element.get(f"{_W}val") or "").lower()
        if props.find(f"{_W}numPr") is not None:
            return f"<p>&bull;&nbsp;{inner}</p>"
    match = re.fullmatch(r"(?:heading|titre|ttulo|berschrift)\s*(\d)", style)
    if match:
        level = min(max(int(match.group(1)), 1), 6)
        return f"<h{level}>{inner}</h{level}>"
    if style == "title":
        return f"<h1>{inner}</h1>"
    return f"<p>{inner}</p>" if inner else "<p>&nbsp;</p>"


def _docx_blocks(parent: ET.Element, rels: dict, pictures: _Pictures) -> list:
    body = []
    for child in parent:
        if child.tag == f"{_W}p":
            body.append(_docx_paragraph(child, rels, pictures))
        elif child.tag == f"{_W}tbl":
            rows = []
            for row in child.findall(f"{_W}tr"):
                rows.append(
                    [
                        "".join(_docx_blocks(cell, rels, pictures))
                        for cell in row.findall(f"{_W}tc")
                    ]
                )
            body.append(_table(rows))
        elif child.tag == f"{_W}sdt":
            content = child.find(f"{_W}sdtContent")
            if content is not None:
                body.extend(_docx_blocks(content, rels, pictures))
    return body


def docx_to_html(data: bytes) -> HtmlDocument:
    """Convert a Word document: text, run styles, lists, tables, pictures."""
    package = _open_zip(data)
    root = _xml(package, "word/document.xml")
    body = root.find(f"{_W}body")
    if body is None:
        raise PreviewError("no body")
    rels = _relations(package, "word/document.xml")
    pictures = _Pictures(package)
    return _page(_docx_blocks(body, rels, pictures), pictures)


# PowerPoint


def _slide_order(package: zipfile.ZipFile) -> list[str]:
    """Return the slide parts in presentation order."""
    root = _xml(package, "ppt/presentation.xml")
    rels = _relations(package, "ppt/presentation.xml")
    slides = [
        rels.get(item.get(f"{_R}id")) for item in root.iter(f"{_P}sldId")
    ]
    return [path for path in slides if path]


def _pptx_paragraphs(shape: ET.Element) -> list[str]:
    title = False
    for holder in shape.iter(f"{_P}ph"):
        title = holder.get("type") in ("title", "ctrTitle")
    lines = []
    for para in shape.iter(f"{_A}p"):
        text = "".join(
            _esc(node.text) if node.tag == f"{_A}t" else "<br>"
            for node in para.iter()
            if node.tag in (f"{_A}t", f"{_A}br")
        )
        if not text:
            continue
        bullet = para.find(f"{_A}pPr/{_A}buChar") is not None
        if title:
            lines.append(f"<h2>{text}</h2>")
        else:
            prefix = "&bull;&nbsp;" if bullet else ""
            lines.append(f"<p>{prefix}{text}</p>")
    return lines


def _pptx_shapes(
    parent: ET.Element, rels: dict, pictures: _Pictures
) -> list[str]:
    body = []
    for child in parent:
        if child.tag == f"{_P}sp":
            body.extend(_pptx_paragraphs(child))
        elif child.tag == f"{_P}grpSp":
            body.extend(_pptx_shapes(child, rels, pictures))
        elif child.tag == f"{_P}pic":
            for blip in child.iter(f"{_A}blip"):
                body.append(pictures.tag(rels.get(blip.get(f"{_R}embed"))))
        elif child.tag == f"{_P}graphicFrame":
            rows = [
                [
                    "".join(_pptx_paragraphs(cell))
                    for cell in row.findall(f"{_A}tc")
                ]
                for row in child.iter(f"{_A}tr")
            ]
            if rows:
                body.append(_table(rows))
    return body


def pptx_to_html(
    data: bytes, label: Callable[[int], str] = lambda n: f"Slide {n}"
) -> HtmlDocument:
    """Convert a presentation: the text, tables and pictures of each slide."""
    package = _open_zip(data)
    pictures = _Pictures(package)
    body = []
    for number, part in enumerate(_slide_order(package), start=1):
        root = _xml(package, part)
        tree = root.find(f"{_P}cSld/{_P}spTree")
        rels = _relations(package, part)
        if number > 1:
            body.append("<hr>")
        body.append(f"<p><i>{_esc(label(number))}</i></p>")
        if tree is not None:
            body.extend(_pptx_shapes(tree, rels, pictures))
    if not body:
        raise PreviewError("no slides")
    return _page(body, pictures)


# OpenDocument text


def _odt_styles(root: ET.Element) -> dict[str, tuple[bool, bool, bool]]:
    """Map automatic style names to (bold, italic, underline)."""
    result = {}
    for style in root.iter(f"{_STYLE}style"):
        props = style.find(f"{_STYLE}text-properties")
        if props is None:
            continue
        underline = props.get(f"{_STYLE}text-underline-style", "none")
        result[style.get(f"{_STYLE}name", "")] = (
            props.get(f"{_FO}font-weight") == "bold",
            props.get(f"{_FO}font-style") == "italic",
            underline != "none",
        )
    return result


def _odt_inline(
    node: ET.Element, styles: dict, package, pictures: _Pictures
) -> str:
    out = [_esc(node.text)]
    for child in node:
        tag = child.tag
        if tag == f"{_TEXT}s":
            out.append("&nbsp;" * int(child.get(f"{_TEXT}c", "1") or 1))
        elif tag == f"{_TEXT}tab":
            out.append("&nbsp;" * 4)
        elif tag == f"{_TEXT}line-break":
            out.append("<br>")
        elif tag == f"{_DRAW}frame":
            for image in child.iter(f"{_DRAW}image"):
                href = image.get(f"{_XLINK}href", "")
                if href and not re.match(r"^[a-z]+:", href, re.I):
                    out.append(pictures.tag(normpath(href).replace("\\", "/")))
        else:
            inner = _odt_inline(child, styles, package, pictures)
            bold, italic, underline = styles.get(
                child.get(f"{_TEXT}style-name", ""), (False, False, False)
            )
            if tag == f"{_TEXT}span":
                if bold:
                    inner = f"<b>{inner}</b>"
                if italic:
                    inner = f"<i>{inner}</i>"
                if underline:
                    inner = f"<u>{inner}</u>"
            out.append(inner)
        out.append(_esc(child.tail))
    return "".join(out)


def _odt_blocks(
    parent: ET.Element, styles: dict, package, pictures: _Pictures
) -> list[str]:
    body = []
    for child in parent:
        if child.tag == f"{_TEXT}h":
            level = int(child.get(f"{_TEXT}outline-level", "1"))
            level = min(max(level, 1), 6)
            text = _odt_inline(child, styles, package, pictures)
            body.append(f"<h{level}>{text}</h{level}>")
        elif child.tag == f"{_TEXT}p":
            text = _odt_inline(child, styles, package, pictures)
            body.append(f"<p>{text or '&nbsp;'}</p>")
        elif child.tag == f"{_TEXT}list":
            for item in child.iter(f"{_TEXT}list-item"):
                for para in item.findall(f"{_TEXT}p"):
                    text = _odt_inline(para, styles, package, pictures)
                    body.append(f"<p>&bull;&nbsp;{text}</p>")
        elif child.tag == f"{_TABLE}table":
            rows = [
                [
                    "".join(_odt_blocks(cell, styles, package, pictures))
                    for cell in row.findall(f"{_TABLE}table-cell")
                ]
                for row in child.iter(f"{_TABLE}table-row")
            ]
            body.append(_table(rows))
    return body


def odt_to_html(data: bytes) -> HtmlDocument:
    """Convert an OpenDocument text file."""
    package = _open_zip(data)
    root = _xml(package, "content.xml")
    body = root.find(
        "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}body/"
        "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}text"
    )
    if body is None:
        raise PreviewError("no text")
    pictures = _Pictures(package)
    blocks = _odt_blocks(body, _odt_styles(root), package, pictures)
    return _page(blocks, pictures)


# Spreadsheets


def _clip(rows: list[list[str]]) -> tuple[list[list[str]], bool]:
    for row in rows:
        while row and not row[-1]:
            row.pop()
    while rows and not rows[-1]:
        rows.pop()
    truncated = len(rows) > MAX_ROWS or any(
        len(row) > MAX_COLUMNS for row in rows
    )
    return [row[:MAX_COLUMNS] for row in rows[:MAX_ROWS]], truncated


def xlsx_sheets(data: bytes) -> list[Sheet]:
    """Read the values (never formulas) of the sheets of an Excel file."""
    from openpyxl import load_workbook

    _open_zip(data).close()
    try:
        book = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as error:  # openpyxl raises many kinds of errors
        raise PreviewError("not a valid workbook") from error
    sheets = []
    try:
        for sheet in book.worksheets[:MAX_SHEETS]:
            rows = []
            for row in sheet.iter_rows(
                max_row=MAX_ROWS + 1, max_col=MAX_COLUMNS + 1, values_only=True
            ):
                rows.append(["" if v is None else str(v) for v in row])
            clipped, truncated = _clip(rows)
            sheets.append(Sheet(sheet.title, clipped, truncated))
    except Exception as error:
        raise PreviewError("workbook is damaged") from error
    finally:
        book.close()
    return sheets


def csv_sheet(data: bytes) -> Sheet:
    """Read a CSV file (UTF-8, or Latin-1 as a fallback)."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    if "\0" in text:
        raise PreviewError("not a text file")
    try:
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    csv.field_size_limit(1 << 20)
    rows = []
    try:
        for row in csv.reader(io.StringIO(text), dialect):
            rows.append(row)
            if len(rows) > MAX_ROWS:
                break
    except csv.Error as error:
        raise PreviewError("not a valid CSV") from error
    clipped, truncated = _clip(rows)
    return Sheet("", clipped, truncated)
