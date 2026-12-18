"""Tests of the user manual: its pages, the Help dialog and the F1 shortcut."""

from html.parser import HTMLParser
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings, Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QApplication, QDialog

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.i18n import current_language, install_translators
from my_secure_passwords.ui.shortcuts import DEFAULTS, shortcuts
from my_secure_passwords.ui.views.help_dialogs import (
    MANUAL_DIR,
    ManualDialog,
    manual_path,
    prepare_manual,
)
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# Language folder -> the title that starts the manual of that language.
TITLES = {
    "en": "User manual",
    "pt_BR": "Manual do usuário",
    "pt_PT": "Manual do utilizador",
    "es": "Manual del usuario",
    "fr": "Manuel de l'utilisateur",
    "de": "Benutzerhandbuch",
}
# The sections of the manual that other pages and the links point to.
ANCHORS = {
    "intro",
    "start",
    "main",
    "categories",
    "credentials",
    "generator",
    "search",
    "trash",
    "audit",
    "leaks",
    "ssh",
    "autotype",
    "transfer",
    "web",
    "settings",
    "security",
    "firefox",
    "faq",
}


class _PageScan(HTMLParser):
    """Collect the anchor names and the picture sources of a page."""

    def __init__(self) -> None:
        super().__init__()
        self.anchors: list[str] = []
        self.images: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and values.get("name"):
            self.anchors.append(values["name"])
        if tag == "img" and values.get("src") is not None:
            self.images.append(values["src"])


def _scan(page: Path) -> _PageScan:
    scan = _PageScan()
    scan.feed(page.read_text(encoding="utf-8"))
    scan.close()
    return scan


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


@pytest.fixture
def settings(tmp_path: Path):
    """Keep the shortcuts in a temporary settings file, never the registry."""
    store = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    shortcuts.bind(store)
    yield store
    shortcuts.bind(None)


@pytest.fixture
def window(qtbot, tmp_path: Path, kdf, settings):
    """Return a shown main window over a new vault."""
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    service = VaultService.create(repository, PASSWORD, kdf)
    main = MainWindow(
        Session(service), SecretClipboard(clipboard=_FakeBoard())
    )
    qtbot.addWidget(main)
    main.show()
    qtbot.waitExposed(main)
    yield main
    main.wipe()
    repository.close()


@pytest.fixture
def restore_language(qapp: QApplication):
    """Put the interface back in English after the test."""
    yield
    install_translators(qapp, "en")


@pytest.mark.parametrize("language", list(TITLES))
def test_page_has_every_anchor(language: str) -> None:
    page = MANUAL_DIR / language / "index.html"
    assert page.is_file()
    anchors = _scan(page).anchors
    assert len(anchors) == 18
    assert len(set(anchors)) == 18
    assert set(anchors) == ANCHORS


@pytest.mark.parametrize("language", list(TITLES))
def test_every_picture_is_a_png_next_to_the_page(language: str) -> None:
    folder = MANUAL_DIR / language
    images = _scan(folder / "index.html").images
    assert images
    for source in images:
        assert "/" not in source and "\\" not in source
        assert Path(source).suffix.lower() == ".png"
        picture = folder / source
        assert picture.is_file(), picture
        assert picture.read_bytes()[:8] == PNG_SIGNATURE, picture


def test_languages_show_the_same_pictures() -> None:
    pictures = {
        language: sorted(_scan(MANUAL_DIR / language / "index.html").images)
        for language in TITLES
    }
    for language in TITLES:
        assert pictures[language] == pictures["en"], language


@pytest.mark.parametrize("language", list(TITLES))
def test_manual_path_of_each_language(language: str) -> None:
    assert manual_path(language) == MANUAL_DIR / language / "index.html"


def test_unknown_language_falls_back_to_english() -> None:
    path = manual_path("it")
    assert path == MANUAL_DIR / "en" / "index.html"
    assert path.is_file()


@pytest.mark.parametrize("language", list(TITLES))
def test_dialog_loads_the_manual_of_each_language(
    qtbot, language: str
) -> None:
    dialog = ManualDialog(language=language)
    qtbot.addWidget(dialog)
    assert dialog.browser.toPlainText().strip()
    headings = []
    block = dialog.browser.document().begin()
    while block.isValid():
        if block.blockFormat().headingLevel() == 1:
            headings.append(block.text())
        block = block.next()
    assert any(TITLES[language] in heading for heading in headings)


def test_links_never_leave_the_manual(qtbot, monkeypatch) -> None:
    opened = []
    monkeypatch.setattr(
        QDesktopServices,
        "openUrl",
        staticmethod(lambda url: opened.append(url) or True),
    )
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    browser = dialog.browser
    assert browser.openLinks() is False
    assert browser.openExternalLinks() is False
    text = browser.toPlainText()
    source = browser.source()

    dialog._follow(QUrl("https://example.com"))
    dialog._follow(QUrl("file:///C:/x"))

    assert opened == []
    assert browser.source() == source
    assert browser.toPlainText() == text


def test_inner_link_scrolls_to_the_section(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    bar = dialog.browser.verticalScrollBar()
    qtbot.waitUntil(lambda: bar.maximum() > 0, timeout=2000)
    dialog._follow(QUrl("#ssh"))
    qtbot.waitUntil(lambda: bar.value() > 0, timeout=2000)


def test_manual_action_is_enabled(window) -> None:
    assert window.manual_action.isEnabled()


def test_manual_action_opens_the_manual(window, monkeypatch) -> None:
    opened = []

    def record(self, *args, **kwargs):
        opened.append(self)
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(ManualDialog, "exec", record)
    window.manual_action.trigger()
    assert len(opened) == 1
    assert isinstance(opened[0], ManualDialog)
    assert opened[0].parent() is window


def test_manual_shortcut_is_f1(window) -> None:
    assert DEFAULTS["manual"] == "F1"
    assert shortcuts.key("manual") == "F1"
    assert window.manual_action.shortcut().toString() == "F1"


def test_current_language_follows_the_translators(
    qapp: QApplication, restore_language
) -> None:
    install_translators(qapp, "es")
    assert current_language() == "es"
    assert manual_path() == MANUAL_DIR / "es" / "index.html"

    install_translators(qapp, "en")
    assert current_language() == "en"
    assert manual_path() == MANUAL_DIR / "en" / "index.html"


@pytest.mark.parametrize("language", ["pt_PT", "fr", "de"])
def test_manual_follows_the_newest_languages(
    qapp: QApplication, restore_language, language: str
) -> None:
    install_translators(qapp, language)
    assert current_language() == language
    assert manual_path() == MANUAL_DIR / language / "index.html"


SMALL_PAGE = (
    '<h2><a name="intro">Intro</a></h2><p>Text.</p>'
    "<h3>Sub</h3><p>More.</p>"
    '<h2><a name="ssh">SSH</a></h2><p>End.</p>'
)


def test_prepare_manual_adds_one_rule_between_chapters() -> None:
    html, _ = prepare_manual(SMALL_PAGE)
    assert html.lower().count('bgcolor="#1b98e0"') == 2 - 1


def test_prepare_manual_lists_chapters_and_sections() -> None:
    _, entries = prepare_manual(SMALL_PAGE)
    assert [(level, title) for level, title, _ in entries] == [
        (0, "Intro"),
        (1, "Sub"),
        (0, "SSH"),
    ]
    assert entries[0][2] == "intro"
    assert entries[2][2] == "ssh"


def test_prepare_manual_anchors_generated_sections() -> None:
    html, entries = prepare_manual(SMALL_PAGE)
    section = entries[1][2]
    assert section
    assert f'<a name="{section}"></a>' in html
    assert "Sub</span>" in html


@pytest.mark.parametrize("language", list(TITLES))
def test_contents_has_eighteen_chapters_with_anchors(
    qtbot, language: str
) -> None:
    dialog = ManualDialog(language=language)
    qtbot.addWidget(dialog)
    contents = dialog.contents
    assert contents.topLevelItemCount() == 18
    for index in range(contents.topLevelItemCount()):
        item = contents.topLevelItem(index)
        assert item.data(0, Qt.ItemDataRole.UserRole)


def test_open_item_scrolls_to_a_distant_chapter(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.show()
    qtbot.waitExposed(dialog)
    bar = dialog.browser.verticalScrollBar()
    qtbot.waitUntil(lambda: bar.maximum() > 0, timeout=2000)
    last = dialog.contents.topLevelItem(
        dialog.contents.topLevelItemCount() - 1
    )
    dialog._open_item(last)
    qtbot.waitUntil(lambda: bar.value() > 0, timeout=2000)


def test_search_selects_a_match_and_moves_between_matches(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.search.setText("SSH")
    cursor = dialog.browser.textCursor()
    assert cursor.hasSelection()
    first = cursor.selectionStart()

    assert dialog._find(False) is True
    second = dialog.browser.textCursor().selectionStart()
    assert second > first

    assert dialog._find(True) is True
    assert dialog.browser.textCursor().selectionStart() == first


def test_search_wraps_around_the_page(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.search.setText("SSH")
    first = dialog.browser.textCursor().selectionStart()
    positions = [first]
    for _ in range(500):
        assert dialog._find(False) is True
        position = dialog.browser.textCursor().selectionStart()
        if position in positions:
            break
        positions.append(position)
    assert len(positions) >= 2
    assert position == first


def test_search_for_missing_text_is_marked(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.search.setText("zzzxxqq")
    assert dialog._find(False) is False
    assert dialog._find(True) is False
    assert dialog.search.styleSheet()

    dialog.search.setText("SSH")
    assert dialog._find(False) is True
    assert dialog.search.styleSheet() == ""


def test_empty_search_finds_nothing(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    dialog.search.setText("")
    assert dialog._find(False) is False
    assert dialog._find(True) is False


def test_dialog_is_ninety_percent_of_the_screen(qtbot) -> None:
    area = QGuiApplication.primaryScreen().availableGeometry()
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    assert abs(dialog.width() - area.width() * 0.9) <= 2
    assert abs(dialog.height() - area.height() * 0.9) <= 2


def test_rendered_manual_contains_the_blue_rule(qtbot) -> None:
    dialog = ManualDialog(language="en")
    qtbot.addWidget(dialog)
    assert "1b98e0" in dialog.browser.toHtml().lower()
