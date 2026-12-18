"""Tests of the document viewer: formats, full screen and zoom."""

import io
import zipfile

import pytest
from openpyxl import Workbook
from PySide6.QtCore import QBuffer, QEvent, QIODevice, Qt, QUrl
from PySide6.QtGui import (
    QColor,
    QImage,
    QKeyEvent,
    QPageSize,
    QPainter,
    QPdfWriter,
)

from my_secure_passwords.core import document_preview as docs
from my_secure_passwords.ui.views.attachment_viewer import (
    ZOOM_STEPS,
    AttachmentViewer,
    can_preview,
)

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _zip(files: dict[str, str | bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as package:
        for name, content in files.items():
            package.writestr(name, content)
    return buffer.getvalue()


GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9"
    b"\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02"
    b"\x02D\x01\x00;"
)


def _image(fmt: str) -> bytes:
    image = QImage(40, 20, QImage.Format.Format_RGB32)
    image.fill(QColor("red"))
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, fmt)
    return bytes(buffer.data())


def _docx() -> bytes:
    body = (
        f"<w:document {W}><w:body>"
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
        "<w:r><w:t>Title</w:t></w:r></w:p>"
        "<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Bold</w:t></w:r>"
        "<w:r><w:t xml:space='preserve'> a &amp; b</w:t></w:r></w:p>"
        "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc>"
        "</w:tr></w:tbl></w:body></w:document>"
    )
    return _zip({"word/document.xml": body})


def _pptx() -> bytes:
    ns = (
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/'
        'main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships"'
    )
    slide = (
        f"<p:sld {ns}><p:cSld><p:spTree><p:sp><p:nvSpPr><p:cNvPr id='1' "
        "name='t'/><p:cNvSpPr/><p:nvPr><p:ph type='title'/></p:nvPr>"
        "</p:nvSpPr><p:txBody><a:p><a:r><a:t>Hello slide</a:t></a:r></a:p>"
        "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    presentation = (
        f"<p:presentation {ns}><p:sldIdLst><p:sldId id='256' r:id='rId1'/>"
        "</p:sldIdLst></p:presentation>"
    )
    rels = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/'
        '2006/relationships"><Relationship Id="rId1" '
        'Target="slides/slide1.xml" Type="x"/></Relationships>'
    )
    return _zip(
        {
            "ppt/presentation.xml": presentation,
            "ppt/_rels/presentation.xml.rels": rels,
            "ppt/slides/slide1.xml": slide,
        }
    )


def _odt() -> bytes:
    ns = (
        'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"'
    )
    content = (
        f"<office:document-content {ns}><office:body><office:text>"
        '<text:h text:outline-level="1">Heading</text:h>'
        "<text:p>Plain <text:span>text</text:span></text:p>"
        "</office:text></office:body></office:document-content>"
    )
    return _zip({"content.xml": content})


def _xlsx() -> bytes:
    book = Workbook()
    book.active.title = "First"
    book.active.append(["a", "b"])
    book.active.append([1, 2])
    book.create_sheet("Second").append(["x"])
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def _pdf() -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    writer = QPdfWriter(buffer)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A5))
    painter = QPainter(writer)
    painter.drawText(200, 400, "pdf text")
    painter.end()
    return bytes(buffer.data())


# The converters


def test_docx_text_style_table_and_escaping():
    result = docs.docx_to_html(_docx())
    assert "<h1>Title</h1>" in result.html
    assert "<b>Bold</b>" in result.html
    assert "a &amp; b" in result.html
    assert "<td><p>cell</p></td>" in result.html


def test_pptx_slide_text_and_label():
    result = docs.pptx_to_html(_pptx(), lambda n: f"Slide #{n}")
    assert "<h2>Hello slide</h2>" in result.html
    assert "Slide #1" in result.html


def test_odt_heading_and_paragraph():
    result = docs.odt_to_html(_odt())
    assert "<h1>Heading</h1>" in result.html
    assert "<p>Plain text</p>" in result.html


def test_xlsx_sheets_values():
    sheets = docs.xlsx_sheets(_xlsx())
    assert [s.name for s in sheets] == ["First", "Second"]
    assert sheets[0].rows == [["a", "b"], ["1", "2"]]


def test_xlsx_never_reads_formulas_as_results_of_execution():
    book = Workbook()
    book.active["A1"] = "=1+1"
    buffer = io.BytesIO()
    book.save(buffer)
    rows = docs.xlsx_sheets(buffer.getvalue())[0].rows
    assert "2" not in str(rows)


def test_csv_detects_the_delimiter_and_clips_rows():
    sheet = docs.csv_sheet(b"a;b\n1;2\n")
    assert sheet.rows == [["a", "b"], ["1", "2"]]
    many = ("x\n" * (docs.MAX_ROWS + 10)).encode()
    clipped = docs.csv_sheet(many)
    assert len(clipped.rows) == docs.MAX_ROWS and clipped.truncated


def test_documents_with_entities_are_refused():
    evil = _zip(
        {
            "word/document.xml": "<!DOCTYPE x [<!ENTITY a 'b'>]>"
            f"<w:document {W}><w:body/></w:document>"
        }
    )
    with pytest.raises(docs.PreviewError):
        docs.docx_to_html(evil)


def test_zip_that_expands_too_much_is_refused(monkeypatch):
    monkeypatch.setattr(docs, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(docs.PreviewError):
        docs.docx_to_html(_docx())


@pytest.mark.parametrize("data", [b"", b"not a zip", b"PK\x03\x04junk"])
def test_damaged_documents_raise_preview_error(data):
    for convert in (docs.docx_to_html, docs.odt_to_html, docs.xlsx_sheets):
        with pytest.raises(docs.PreviewError):
            convert(data)


@pytest.mark.parametrize(
    "name, kind",
    [
        ("a.DOCX", "docx"),
        ("a.xlsx", "xlsx"),
        ("a.pptx", "pptx"),
        ("a.pdf", "pdf"),
        ("a.txt", "text"),
        ("a.md", "markdown"),
        ("a.csv", "csv"),
        ("a.jpg", "image"),
        ("a.JPEG", "image"),
        ("a.png", "image"),
        ("a.gif", "image"),
        ("a.tiff", "image"),
        ("a.tif", "image"),
        ("a.odt", "odt"),
        ("a.doc", None),
        ("noext", None),
    ],
)
def test_kind_of_by_extension(name, kind):
    assert docs.kind_of(name) == kind


# The viewer


@pytest.mark.parametrize(
    "name, data, kind",
    [
        ("a.docx", _docx(), "document"),
        ("a.pptx", _pptx(), "document"),
        ("a.odt", _odt(), "document"),
        ("a.xlsx", _xlsx(), "sheet"),
        ("a.csv", b"a,b\n1,2\n", "sheet"),
        ("a.pdf", _pdf, "pdf"),
        ("a.md", b"# Title\n\ntext", "markdown"),
        ("a.txt", b"plain", "text"),
        ("a.jpg", lambda: _image("JPG"), "image"),
        ("a.jpeg", lambda: _image("JPG"), "image"),
        ("a.png", lambda: _image("PNG"), "image"),
        ("a.gif", lambda: GIF, "image"),
        ("a.tif", lambda: _image("TIFF"), "image"),
        ("a.tiff", lambda: _image("TIFF"), "image"),
    ],
)
def test_viewer_shows_each_format(qtbot, name, data, kind):
    data = data() if callable(data) else data
    assert can_preview(data, name)
    viewer = AttachmentViewer(name, data)
    qtbot.addWidget(viewer)
    assert viewer.kind == kind
    assert not viewer.full_screen_button.isHidden()


@pytest.mark.parametrize(
    "name, data",
    [
        ("a.docx", b"not a zip"),
        ("a.pdf", b"not a pdf"),
        ("a.xlsx", b"PK\x03\x04junk"),
        ("a.doc", b"\x00\x01binary"),
    ],
)
def test_viewer_says_when_the_file_cannot_be_shown(qtbot, name, data):
    viewer = AttachmentViewer(name, data)
    qtbot.addWidget(viewer)
    assert viewer.kind == "none"
    assert viewer.full_screen_button.isHidden()


def test_can_preview_checks_signatures_of_office_files():
    assert not can_preview(b"plain", "a.docx")
    assert not can_preview(b"plain", "a.pdf")
    assert can_preview(_docx(), "a.docx")


def test_document_text_is_shown(qtbot):
    viewer = AttachmentViewer("a.docx", _docx())
    qtbot.addWidget(viewer)
    assert "Bold a & b" in viewer._view.toPlainText()


def test_markdown_is_rendered(qtbot):
    viewer = AttachmentViewer("a.md", b"# Big\n\nbody")
    qtbot.addWidget(viewer)
    assert viewer._view.toPlainText().startswith("Big")


def test_spreadsheet_has_a_tab_per_sheet(qtbot):
    viewer = AttachmentViewer("a.xlsx", _xlsx())
    qtbot.addWidget(viewer)
    assert viewer._view.count() == 2
    assert viewer._view._tables[0].item(1, 1).text() == "2"


# Full screen and zoom


def test_zoom_controls_show_only_in_full_screen(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    assert not viewer.zoom_in_button.isVisible()
    viewer.toggle_full_screen()
    assert viewer.isFullScreen()
    assert viewer.zoom_in_button.isVisible()
    viewer.toggle_full_screen()
    assert not viewer.isFullScreen()
    assert not viewer.zoom_in_button.isVisible()


def test_zoom_steps_and_label(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    viewer.toggle_full_screen()
    viewer.zoom_in_button.click()
    assert viewer.zoom_label.text() == "125%"
    viewer.zoom_out_button.click()
    viewer.zoom_out_button.click()
    assert viewer.zoom_label.text() == "75%"
    viewer.zoom_reset_button.click()
    assert viewer.zoom_label.text() == "100%"
    for _ in range(20):
        viewer.zoom_in_button.click()
    assert viewer.zoom_label.text() == f"{ZOOM_STEPS[-1]}%"


def test_zoom_changes_the_size_of_the_text(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    viewer.toggle_full_screen()
    before = viewer._view.font().pointSizeF()
    viewer.set_zoom(200)
    assert viewer._view.font().pointSizeF() > before


def test_leaving_full_screen_resets_the_zoom(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    viewer.toggle_full_screen()
    viewer.set_zoom(300)
    viewer.toggle_full_screen()
    assert viewer.zoom_label.text() == "100%"


def test_escape_leaves_full_screen_before_closing(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    viewer.toggle_full_screen()
    viewer.reject()
    assert not viewer.isFullScreen() and viewer.isVisible()
    viewer.reject()
    assert not viewer.isVisible()


def test_keys_zoom_only_in_full_screen(qtbot):
    viewer = AttachmentViewer("a.txt", b"hello")
    qtbot.addWidget(viewer)
    viewer.show()
    ctrl = Qt.KeyboardModifier.ControlModifier
    viewer.keyPressEvent(
        QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Plus, ctrl)
    )
    assert viewer.zoom_label.text() == "100%"
    none = Qt.KeyboardModifier.NoModifier
    viewer.keyPressEvent(QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_F11, none))
    assert viewer.isFullScreen()
    viewer.keyPressEvent(
        QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Plus, ctrl)
    )
    assert viewer.zoom_label.text() == "125%"


def test_picture_zoom_scales_the_pixmap(qtbot):
    viewer = AttachmentViewer("a.png", _image("PNG"))
    qtbot.addWidget(viewer)
    viewer.show()
    viewer.toggle_full_screen()
    viewer.set_zoom(200)
    assert viewer._view._labels[0].pixmap().width() == 80


def test_pdf_and_sheet_accept_zoom(qtbot):
    for name, data in (("a.pdf", _pdf()), ("a.csv", b"a,b\n1,2")):
        viewer = AttachmentViewer(name, data)
        qtbot.addWidget(viewer)
        viewer.show()
        viewer.toggle_full_screen()
        viewer.set_zoom(150)
        viewer.set_zoom(100)
        assert viewer.zoom_label.text() == "100%"


def test_external_resources_are_never_loaded(qtbot):
    viewer = AttachmentViewer("a.md", b"![x](C:/Windows/win.ini)")
    qtbot.addWidget(viewer)
    assert viewer._view.loadResource(2, QUrl("x")) is None
