"""The Help menu dialogs: manual, keyboard shortcuts and About."""

import re
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import (
    QGuiApplication,
    QKeySequence,
    QShortcut,
    QTextCursor,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QKeySequenceEdit,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from my_secure_passwords.config import (
    APP_NAME,
    APP_VERSION,
    REPOSITORY_URL,
    SUPPORT_EMAIL,
    WEBSITE_URL,
)
from my_secure_passwords.ui.i18n import DEFAULT_LANGUAGE, current_language
from my_secure_passwords.ui.icons import app_icon
from my_secure_passwords.ui.shortcuts import DEFAULTS, shortcuts


def _close_button(dialog: QDialog, text: str) -> QDialogButtonBox:
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    close = buttons.button(QDialogButtonBox.StandardButton.Close)
    close.setText(text)
    close.setProperty("tall", True)
    buttons.rejected.connect(dialog.reject)
    return buttons


class ShortcutsDialog(QDialog):
    """List the keyboard shortcuts and let the user change them."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("Keyboard shortcuts"))
        self.setMinimumSize(500, 560)
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(
            [self.tr("Action"), self.tr("Shortcut")]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.editors: dict[str, QKeySequenceEdit] = {}
        current = shortcuts.all()
        for name, text in self.names().items():
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(text))
            editor = QKeySequenceEdit(QKeySequence(current[name]))
            editor.setMaximumSequenceLength(1)
            self.editors[name] = editor
            self.table.setCellWidget(row, 1, editor)
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(
            row, 0, QTableWidgetItem(self.tr("Switch between the lists"))
        )
        self.table.setItem(row, 1, QTableWidgetItem("Tab"))
        self.error = QLabel()
        self.error.setObjectName("warning")
        self.error.setWordWrap(True)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.RestoreDefaults
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText(
            self.tr("Save")
        )
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            self.tr("Cancel")
        )
        buttons.button(
            QDialogButtonBox.StandardButton.RestoreDefaults
        ).setText(self.tr("Restore defaults"))
        for button in buttons.buttons():
            button.setProperty("tall", True)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        buttons.button(
            QDialogButtonBox.StandardButton.RestoreDefaults
        ).clicked.connect(self._restore)
        layout = QVBoxLayout(self)
        layout.addWidget(self.table)
        layout.addWidget(self.error)
        layout.addWidget(buttons)

    def names(self) -> dict[str, str]:
        """Return the identifier and the displayed name of each shortcut."""
        return {
            "lock": self.tr("Lock"),
            "new_category": self.tr("New category"),
            "new_credential": self.tr("New credential"),
            "copy_username": self.tr("Copy user name"),
            "copy_password": self.tr("Copy password"),
            "open_url": self.tr("Open URL"),
            "autotype": self.tr("Auto-Type"),
            "ssh_connect": self.tr("Connect with SSH"),
            "search": self.tr("Search credentials"),
            "save": self.tr("Save (in the edit windows)"),
            "cancel": self.tr("Cancel (in the edit windows)"),
            "file_menu": self.tr("File menu"),
            "tools_menu": self.tr("Tools menu"),
            "help_menu": self.tr("Help menu"),
            "manual": self.tr("User manual"),
            "minimize": self.tr("Minimize to the system tray"),
        }

    def keys(self) -> dict[str, str]:
        """Return the key sequences typed in the editors."""
        return {
            name: editor.keySequence().toString()
            for name, editor in self.editors.items()
        }

    def _restore(self) -> None:
        for name, editor in self.editors.items():
            editor.setKeySequence(QKeySequence(DEFAULTS[name]))
        self.error.setText("")

    def _save(self) -> None:
        keys = self.keys()
        values = list(keys.values())
        if "" in values:
            self.error.setText(self.tr("Every action needs a shortcut."))
            return
        if len(set(values)) != len(values):
            self.error.setText(
                self.tr("Two actions cannot use the same shortcut.")
            )
            return
        shortcuts.save(keys)
        self.accept()


class AboutDialog(QDialog):
    """Show the name, version, license and addresses of the application."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("About"))
        self.setMinimumWidth(420)
        logo = QLabel()
        logo.setPixmap(app_icon().pixmap(64, 64))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text = QLabel(
            "<h3 align='center'>{0}</h3><p align='center'>{1}</p>"
            "<p align='center'>{2}<br>{3}</p>"
            "<p align='center'><a href='{4}'>{4}</a><br>"
            "<a href='{5}'>{5}</a><br>"
            "<a href='mailto:{6}'>{6}</a><br><br>"
            "{7}<br></p>".format(
                APP_NAME,
                self.tr("Version {0}").format(APP_VERSION),
                self.tr(
                    "Free software under the GNU General Public License, "
                    "version 3."
                ),
                self.tr("Your data is encrypted with AES-256."),
                WEBSITE_URL,
                REPOSITORY_URL,
                SUPPORT_EMAIL,
                self.tr("Developer: {0}").format("Diego Mendes Rodrigues"),
            )
        )
        self.text.setTextFormat(Qt.TextFormat.RichText)
        self.text.setWordWrap(True)
        self.text.setOpenExternalLinks(True)
        layout = QVBoxLayout(self)
        layout.addWidget(logo)
        layout.addWidget(self.text)
        layout.addWidget(_close_button(self, self.tr("Close")))


class UpdateNotice(QMessageBox):
    """Tell whether the installed version is the latest one.

    When a newer version exists, a Download button is offered; after
    ``exec()``, ``wants_download`` tells whether the user chose it. The
    caller opens the web site: the window itself opens nothing.
    """

    def __init__(self, newer: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setIcon(QMessageBox.Icon.Information)
        self.setWindowTitle(APP_NAME)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.download_button: QPushButton | None = None
        if newer:
            self.setText(
                self.tr("There is a newer version available for download.")
            )
            self.download_button = self.addButton(
                self.tr("Download"), QMessageBox.ButtonRole.ActionRole
            )
        else:
            self.setText(self.tr("The installed version is up to date."))
        self.ok_button = self.addButton(
            self.tr("OK"), QMessageBox.ButtonRole.AcceptRole
        )
        self.setDefaultButton(self.ok_button)
        self.setEscapeButton(self.ok_button)

    @property
    def wants_download(self) -> bool:
        """Tell whether the user chose the Download button."""
        return (
            self.download_button is not None
            and self.clickedButton() is self.download_button
        )


MANUAL_DIR = Path(__file__).parents[2] / "manual"


def manual_path(language: str | None = None) -> Path:
    """Return the manual page for a language (English if it is missing)."""
    language = language or current_language()
    page = MANUAL_DIR / language / "index.html"
    if not page.is_file():
        page = MANUAL_DIR / DEFAULT_LANGUAGE / "index.html"
    return page


#: A blue rule, with room around it, that separates the areas of the manual.
_RULE = (
    '<table width="100%" cellspacing="0" cellpadding="0"><tr>'
    '<td height="3" bgcolor="#1B98E0" style="font-size:1px">&nbsp;</td>'
    "</tr></table>"
    '<p style="margin:0; font-size:12px">&nbsp;</p>'
)
#: The chapter number in a blue square, then the title.
_BADGE = (
    '<table cellspacing="0" cellpadding="0"><tr>'
    '<td bgcolor="#1B98E0" width="52" align="center" valign="middle">'
    '<span style="color:#ffffff; font-size:22pt; font-weight:bold">'
    '{number}</span></td><td width="16"></td>'
    '<td valign="middle"><span style="color:#1B98E0; font-size:22pt; '
    'font-weight:bold">{title}</span></td></tr></table>'
)
_NUMBERED = re.compile(r'^(<a name="[^"]+">)?\s*(\d+)\.\s*(.*)$', re.DOTALL)
_STYLE = """
body { font-size: 19px; }
h1 { color: #1B98E0; font-size: 28pt; }
h2 { color: #1B98E0; font-size: 22pt; }
h3 { color: #1B98E0; font-size: 21px; }
td { font-size: 19px; }
"""
#: One blank line.
_SPACE = '<p style="margin:0; font-size:19px">&nbsp;</p>'
_CAPTION = re.compile(r'(<p align="center"><i>.*?</i></p>)', re.DOTALL)
_HEADING = re.compile(r"<h([23])>(.*?)</h\1>", re.DOTALL)
_TAG = re.compile(r"<[^>]+>")


def prepare_manual(html: str) -> tuple[str, list[tuple[int, str, str]]]:
    """Add the blue rules and the anchors, and list the headings.

    Returns:
        The page and the table of contents as ``(level, title, anchor)``,
        where level 0 is a chapter and 1 a section of it.
    """
    entries: list[tuple[int, str, str]] = []
    chapters = 0
    # Tables are centered and, like the caption of a picture, are followed
    # by a blank line; so is the first paragraph, under the title.
    html = re.sub(r"<table(?![^>]*align)", '<table align="center"', html)
    html = html.replace("</table>", "</table>" + _SPACE)
    html = _CAPTION.sub(r"\1" + _SPACE, html)
    html = re.sub(
        r"(</h1>\s*<p>.*?</p>)", r"\1" + _SPACE, html, count=1, flags=re.DOTALL
    )

    def convert(match: re.Match) -> str:
        nonlocal chapters
        level, body = int(match.group(1)), match.group(2)
        label = _TAG.sub("", body).strip()
        if level == 2:
            anchor = re.search(r'name="([^"]+)"', body)
            name = anchor.group(1) if anchor else f"chapter{chapters}"
            entries.append((0, label, name))
            rule = _SPACE + _RULE if chapters else ""
            chapters += 1
            if not anchor:
                body = f'<a name="{name}">{body}</a>'
            numbered = _NUMBERED.match(body)
            if numbered:
                title = numbered.group(3).removesuffix("</a>")
                badge = _BADGE.format(number=numbered.group(2), title=title)
                return f'{rule}<a name="{name}"></a>{badge}'
            return f"{rule}<h2>{body}</h2>"
        name = f"section{len(entries)}"
        entries.append((1, label, name))
        # A paragraph with a sized span: the size of a heading tag is ignored.
        return (
            f'{_SPACE}<a name="{name}"></a><p>'
            f'<span style="color:#1B98E0; font-size:21px; font-weight:bold">'
            f"{body}</span></p>"
        )

    html = _HEADING.sub(convert, html)
    # Never more than one blank line, whatever came before a heading.
    html = re.sub(f"(?:{re.escape(_SPACE)}\\s*){{2,}}", _SPACE, html)
    return html, entries


class ManualDialog(QDialog):
    """Show the user manual, in the language of the interface.

    The pages and pictures are packaged with the application and shown
    inside it: no address outside the manual folder is ever opened. A table
    of contents on the left jumps to a chapter or section, and the search
    box at the bottom finds text in the whole manual.
    """

    def __init__(
        self, parent: QWidget | None = None, language: str | None = None
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(self.tr("User manual"))
        self.setWindowIcon(app_icon())
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            area = screen.availableGeometry()
            self.resize(int(area.width() * 0.9), int(area.height() * 0.9))
        else:
            self.resize(1200, 800)
        self.setWindowFlag(Qt.WindowType.WindowMaximizeButtonHint, True)
        page = manual_path(language)
        self.browser = QTextBrowser()
        # Links stay inside the manual: nothing else is opened or loaded.
        self.browser.setOpenLinks(False)
        self.browser.setOpenExternalLinks(False)
        self.browser.setSearchPaths([str(page.parent)])
        self.browser.anchorClicked.connect(self._follow)
        self.browser.document().setDefaultStyleSheet(_STYLE)
        html, entries = prepare_manual(page.read_text(encoding="utf-8"))
        self.browser.setHtml(html)

        self.contents = QTreeWidget()
        self.contents.setHeaderLabel(self.tr("Contents"))
        self.contents.setMinimumWidth(300)
        self.contents.setMaximumWidth(380)
        self.contents.setIndentation(14)
        font = self.contents.font()
        font.setPointSize(font.pointSize() + 2)
        self.contents.setFont(font)
        chapter: QTreeWidgetItem | None = None
        for level, title, anchor in entries:
            item = QTreeWidgetItem([title])
            item.setData(0, Qt.ItemDataRole.UserRole, anchor)
            if level == 0 or chapter is None:
                self.contents.addTopLevelItem(item)
                chapter = item
            else:
                chapter.addChild(item)
        self.contents.itemClicked.connect(self._open_item)

        self.search = QLineEdit()
        self.search.setPlaceholderText(self.tr("Search the manual (Ctrl+F)"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._search_changed)
        self.search.returnPressed.connect(lambda: self._find(False))
        self.previous = QPushButton(self.tr("Previous"))
        self.previous.clicked.connect(lambda: self._find(True))
        self.next = QPushButton(self.tr("Next"))
        self.next.clicked.connect(lambda: self._find(False))
        for button in (self.previous, self.next):
            button.setProperty("tall", True)
        QShortcut(QKeySequence("Ctrl+F"), self, self._focus_search)

        top = QHBoxLayout()
        top.addWidget(self.contents, 1)
        top.addWidget(self.browser, 3)
        bottom = QHBoxLayout()
        bottom.addWidget(self.search, 1)
        bottom.addWidget(self.previous)
        bottom.addWidget(self.next)
        bottom.addWidget(_close_button(self, self.tr("Close")))
        layout = QVBoxLayout(self)
        layout.addLayout(top, 1)
        layout.addLayout(bottom)

    def _follow(self, url: QUrl) -> None:
        """Jump to a place of the manual; ignore any other address."""
        if not url.scheme() and url.fragment():
            self.browser.scrollToAnchor(url.fragment())

    def _open_item(self, item: QTreeWidgetItem) -> None:
        """Scroll the manual to the chapter or section that was clicked."""
        self.browser.scrollToAnchor(item.data(0, Qt.ItemDataRole.UserRole))

    def _focus_search(self) -> None:
        self.search.setFocus()
        self.search.selectAll()

    def _search_changed(self, text: str) -> None:
        """Search again from the top while the text is typed."""
        self.browser.moveCursor(QTextCursor.MoveOperation.Start)
        self._find(False)

    def _find(self, backward: bool) -> bool:
        """Select the next (or previous) match, wrapping around the page."""
        text = self.search.text()
        if not text:
            self.browser.moveCursor(QTextCursor.MoveOperation.Start)
            self._mark(True)
            return False
        flags = QTextDocument.FindFlag(0)
        if backward:
            flags = QTextDocument.FindFlag.FindBackward
        found = self.browser.find(text, flags)
        if not found:
            end = QTextCursor.MoveOperation.End
            start = QTextCursor.MoveOperation.Start
            self.browser.moveCursor(end if backward else start)
            found = self.browser.find(text, flags)
        self._mark(found)
        return found

    def _mark(self, found: bool) -> None:
        """Show in red a search text that is nowhere in the manual."""
        self.search.setStyleSheet("" if found else "color: #c0392b;")
