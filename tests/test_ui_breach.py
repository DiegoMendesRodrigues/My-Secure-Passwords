"""Tests of the leak check window, the saved reports and their menu items.

The leak service is replaced by fake functions and every message box and
dialog is recorded instead of shown, so nothing waits for a person.
"""

import hashlib
import json
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from PySide6.QtCore import QCoreApplication, QFile, QLocale, QSettings, Qt
from PySide6.QtWidgets import (
    QDialog,
    QHeaderView,
    QMessageBox,
    QProgressDialog,
)

from my_secure_passwords.core import breach, vault_service
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Report
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import resources_rc, theme  # noqa: F401
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.shortcuts import shortcuts
from my_secure_passwords.ui.views import breach_dialogs, main_window
from my_secure_passwords.ui.views.breach_dialogs import (
    BreachHistoryDialog,
    BreachReportDialog,
)
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

ROOT = Path(__file__).resolve().parents[1]
I18N = ROOT / "assets" / "i18n"
PASSWORD = "correct horse battery"
LEAKED = "password123"
CLEAN = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"
ROLE = Qt.ItemDataRole.UserRole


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


def digest(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


@pytest.fixture(autouse=True)
def bound(tmp_path: Path, qapp):
    """Keep the shortcuts in a temporary settings file, never the registry."""
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    shortcuts.bind(settings)
    yield settings
    shortcuts.bind(None)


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


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def make_window(service):
    """Return a factory of windows over one vault, wiped afterwards."""
    created = []

    def build() -> MainWindow:
        window = MainWindow(
            Session(service), SecretClipboard(clipboard=_FakeBoard())
        )
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


@pytest.fixture
def clock(monkeypatch):
    """Give every saved report a later time, so the order is known."""
    stamps = [f"2026-12-17T10:00:{second:02d}+00:00" for second in range(60)]
    used: list[str] = []

    def tick() -> str:
        value = stamps[len(used)]
        used.append(value)
        return value

    monkeypatch.setattr(vault_service, "_now", tick)
    return used


@pytest.fixture
def questions(monkeypatch):
    """Record the questions; the answer is chosen by the test."""
    state = {"asked": [], "answer": QMessageBox.StandardButton.No}

    def question(parent, title, text, *args, **kwargs):
        state["asked"].append(text)
        return state["answer"]

    monkeypatch.setattr(QMessageBox, "question", staticmethod(question))
    return state


@pytest.fixture
def warnings(monkeypatch):
    """Record the warnings instead of showing them."""
    recorded: list[str] = []

    def warning(parent, title, text, *args, **kwargs):
        recorded.append(text)
        return QMessageBox.StandardButton.Ok

    monkeypatch.setattr(QMessageBox, "warning", staticmethod(warning))
    return recorded


class FakeLeakService:
    """Answers the range requests from a table and records the prefixes."""

    def __init__(self, leaks: dict[str, int] | None = None) -> None:
        self.table: dict[str, dict[str, int]] = {}
        for password, count in (leaks or {}).items():
            value = digest(password)
            self.table.setdefault(value[:5], {})[value[5:]] = count
        self.prefixes: list[str] = []

    def __call__(self, prefix: str) -> str:
        self.prefixes.append(prefix)
        return "\r\n".join(
            f"{suffix}:{count}"
            for suffix, count in self.table.get(prefix, {}).items()
        )


@pytest.fixture
def leak_service(monkeypatch):
    """Replace the leak service with a fake; the network is never used."""

    def install_fake(leaks=None, error: Exception | None = None):
        fake = FakeLeakService(leaks)
        if error is not None:

            def failing(prefix: str) -> str:
                fake.prefixes.append(prefix)
                raise error

            fetch = failing
        else:
            fetch = fake

        def factory(*args, **kwargs):
            return fetch

        monkeypatch.setattr(breach, "http_fetch", factory)
        return fake

    return install_fake


class Shown:
    """What the leak check showed: the report windows and the calls."""

    def __init__(self) -> None:
        self.dialogs: list = []
        self.calls: list = []


@pytest.fixture
def shown_reports(monkeypatch):
    """Record the leak report windows that would be shown."""
    shown = Shown()
    real_show = MainWindow._show_breach_report

    class RecordingReport(BreachReportDialog):
        def exec(self, *args, **kwargs):
            shown.dialogs.append(self)
            return QDialog.DialogCode.Rejected

    def spy(self, report, created_at, credentials=None):
        shown.calls.append((report, created_at))
        return real_show(self, report, created_at, credentials)

    monkeypatch.setattr(main_window, "BreachReportDialog", RecordingReport)
    monkeypatch.setattr(MainWindow, "_show_breach_report", spy)
    return shown


def _add(service, password: str, name: str = "Mail") -> uuid.UUID:
    if not service.categories():
        service.add_category("Bank", "bank")
    category = service.categories()[0]
    credential = service.add_credential(
        category.id,
        name,
        "key-round",
        username="ana",
        password=password,
    )
    return credential.id


def _save(service, checked: int, found: list[breach.Finding]) -> Report:
    data = breach.BreachReport(checked, found).to_data()
    return service.save_report(breach.REPORT_KIND, data)


def _finding(name: str = "Mail", count: int = 5) -> breach.Finding:
    return breach.Finding(uuid.uuid4(), name, "ana", "web_login", count)


# Running the check from the Tools menu


def test_question_names_the_service_and_the_five_characters(
    make_window, service, questions, leak_service
):
    _add(service, LEAKED)
    fake = leak_service({LEAKED: 3})
    questions["answer"] = QMessageBox.StandardButton.No

    make_window().run_breach_check()

    [text] = questions["asked"]
    assert "api.pwnedpasswords.com" in text
    assert "first 5 characters" in text
    assert fake.prefixes == []


def test_answering_no_checks_nothing_and_saves_nothing(
    make_window, service, questions, leak_service, shown_reports
):
    _add(service, LEAKED)
    fake = leak_service({LEAKED: 3})
    questions["answer"] = QMessageBox.StandardButton.No

    make_window().run_breach_check()

    assert fake.prefixes == []
    assert service.reports() == []
    assert shown_reports.calls == []


def test_answering_yes_saves_the_report_and_shows_it(
    make_window, service, questions, leak_service, shown_reports
):
    _add(service, LEAKED)
    _add(service, CLEAN, "Other")
    leak_service({LEAKED: 10})
    questions["answer"] = QMessageBox.StandardButton.Yes

    make_window().run_breach_check()

    [saved] = service.reports("breach")
    assert saved.data["checked"] == 2
    [finding] = saved.data["found"]
    assert finding["name"] == "Mail"
    assert finding["count"] == 10
    [(report, _created)] = shown_reports.calls
    [dialog] = shown_reports.dialogs
    assert isinstance(dialog, BreachReportDialog)
    assert [item.name for item in dialog.report.found] == ["Mail"]


def test_saved_report_holds_no_password_or_hash(
    make_window, service, questions, leak_service, shown_reports
):
    _add(service, LEAKED)
    leak_service({LEAKED: 10})
    questions["answer"] = QMessageBox.StandardButton.Yes

    make_window().run_breach_check()

    [saved] = service.reports("breach")
    text = json.dumps(saved.data)
    assert LEAKED not in text
    assert digest(LEAKED) not in text
    assert digest(LEAKED)[5:] not in text


def test_leak_service_error_warns_and_saves_nothing(
    make_window, service, questions, leak_service, shown_reports, warnings
):
    _add(service, LEAKED)
    leak_service(error=breach.BreachError("offline"))
    questions["answer"] = QMessageBox.StandardButton.Yes

    make_window().run_breach_check()

    [message] = warnings
    assert "could not be reached" in message
    assert service.reports() == []
    assert shown_reports.calls == []


def test_cancelled_check_saves_nothing(
    make_window,
    service,
    questions,
    leak_service,
    shown_reports,
    warnings,
    monkeypatch,
):
    _add(service, LEAKED)
    fake = leak_service({LEAKED: 10})
    questions["answer"] = QMessageBox.StandardButton.Yes

    class Cancelling(QProgressDialog):
        def wasCanceled(self) -> bool:
            return True

    monkeypatch.setattr(main_window, "QProgressDialog", Cancelling)

    make_window().run_breach_check()

    assert fake.prefixes == []
    assert service.reports() == []
    assert shown_reports.calls == []
    assert warnings == []


def test_choosing_a_credential_in_the_report_edits_it(
    make_window,
    service,
    questions,
    leak_service,
    monkeypatch,
):
    credential_id = _add(service, LEAKED)
    leak_service({LEAKED: 10})
    questions["answer"] = QMessageBox.StandardButton.Yes
    edited = []

    class Choosing(BreachReportDialog):
        def exec(self, *args, **kwargs):
            self.chosen = credential_id
            return QDialog.DialogCode.Accepted

    monkeypatch.setattr(main_window, "BreachReportDialog", Choosing)
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential),
    )

    make_window().run_breach_check()

    [credential] = edited
    assert credential.id == credential_id


# Choosing a credential by its id


def test_edit_chosen_with_unknown_id_opens_nothing(
    make_window, service, monkeypatch
):
    _add(service, CLEAN)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential),
    )

    make_window()._edit_chosen(uuid.uuid4())

    assert edited == []


def test_edit_chosen_none_opens_nothing(make_window, service, monkeypatch):
    _add(service, CLEAN)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential),
    )

    make_window()._edit_chosen(None)

    assert edited == []


def test_edit_chosen_opens_the_credential_with_that_id(
    make_window, service, monkeypatch
):
    credential_id = _add(service, CLEAN)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential),
    )

    make_window()._edit_chosen(credential_id)

    [credential] = edited
    assert credential.id == credential_id


# The report window


def _report_dialog(qtbot, found, checked=5, created_at=""):
    report = breach.BreachReport(checked, found)
    dialog = BreachReportDialog(
        report, created_at or "2026-12-17T10:00:00+00:00"
    )
    qtbot.addWidget(dialog)
    return dialog


def test_report_lists_each_finding_with_its_count(qtbot):
    first = _finding("Bank", 1234)
    second = _finding("Mail", 7)
    dialog = _report_dialog(qtbot, [first, second])

    tree = dialog.tree
    assert tree.topLevelItemCount() == 2
    row = tree.topLevelItem(0)
    assert row.text(0) == "Bank"
    assert row.text(1) == "ana"
    # Grouped as the language of the interface groups numbers.
    assert row.text(2) == f"{QLocale().toString(1234)} times"
    assert tree.topLevelItem(1).text(2) == "7 times"


def test_report_summary_with_findings(qtbot):
    dialog = _report_dialog(qtbot, [_finding(), _finding()], checked=5)

    assert dialog.summary.text() == (
        "2 of 5 passwords were found in known leaks."
    )


def test_report_summary_without_findings(qtbot):
    dialog = _report_dialog(qtbot, [], checked=3)

    assert dialog.summary.text() == (
        "None of the 3 passwords was found in known leaks."
    )
    assert dialog.tree.topLevelItemCount() == 0


def test_report_shows_the_check_date(qtbot):
    dialog = _report_dialog(qtbot, [], created_at="2026-12-17T10:00:00+00:00")

    assert dialog.when_label.text().startswith("Checked on ")


def test_double_click_chooses_the_credential_and_accepts(qtbot):
    finding = _finding("Bank")
    dialog = _report_dialog(qtbot, [finding])

    dialog.tree.itemDoubleClicked.emit(dialog.tree.topLevelItem(0), 0)

    assert dialog.chosen == finding.credential_id
    assert dialog.result() == QDialog.DialogCode.Accepted


def test_report_without_double_click_chooses_nothing(qtbot):
    dialog = _report_dialog(qtbot, [_finding()])

    assert dialog.chosen is None


# The history window


def test_history_lists_the_newest_report_first(qtbot, service, clock):
    first = _save(service, 1, [])
    second = _save(service, 2, [])
    third = _save(service, 3, [])

    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    ids = [
        dialog.tree.topLevelItem(row).data(0, ROLE).id
        for row in range(dialog.tree.topLevelItemCount())
    ]
    assert ids == [third.id, second.id, first.id]


def test_history_columns_show_checked_and_found(qtbot, service, clock):
    _save(service, 9, [_finding(), _finding()])

    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    row = dialog.tree.topLevelItem(0)
    assert row.text(1) == "9"
    assert row.text(2) == "2"
    assert dialog.tree.headerItem().text(1) == "Passwords checked"
    assert dialog.tree.headerItem().text(2) == "Found in leaks"


def test_history_without_reports_shows_the_notice(qtbot, service):
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    assert dialog.tree.topLevelItemCount() == 0
    assert dialog.empty_label.isVisibleTo(dialog)
    assert not dialog.open_button.isEnabled()
    assert not dialog.delete_button.isEnabled()


def test_history_with_reports_hides_the_notice(qtbot, service, clock):
    _save(service, 1, [])

    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    assert not dialog.empty_label.isVisibleTo(dialog)
    assert dialog.open_button.isEnabled()
    assert dialog.delete_button.isEnabled()


def test_open_and_delete_are_disabled_without_a_selection(
    qtbot, service, clock
):
    _save(service, 1, [])
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    dialog.tree.setCurrentItem(None)
    dialog.tree.clearSelection()

    assert not dialog.open_button.isEnabled()
    assert not dialog.delete_button.isEnabled()


def test_history_resizes_the_date_free_columns_to_their_contents(
    qtbot, service, clock
):
    _save(service, 1, [])

    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    header = dialog.tree.header()
    assert (
        header.sectionResizeMode(1) == QHeaderView.ResizeMode.ResizeToContents
    )
    assert (
        header.sectionResizeMode(2) == QHeaderView.ResizeMode.ResizeToContents
    )


@pytest.mark.parametrize(
    ("scheme", "dark_text"),
    [(Qt.ColorScheme.Light, True), (Qt.ColorScheme.Dark, False)],
)
def test_selected_history_row_has_readable_text(
    qapp, qtbot, service, clock, scheme, dark_text
):
    _save(service, 3, [_finding()])
    qapp.setStyleSheet(theme.style_sheet(scheme))
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)
    dialog.resize(600, 300)
    dialog.show()
    qtbot.waitExposed(dialog)
    item = dialog.tree.topLevelItem(0)
    dialog.tree.setCurrentItem(item)
    assert item.isSelected()

    image = dialog.tree.viewport().grab().toImage()
    dark = bright = 0
    for column in range(dialog.tree.columnCount()):
        rect = dialog.tree.visualRect(dialog.tree.indexFromItem(item, column))
        for x in range(rect.left(), rect.right() + 1):
            for y in range(rect.top(), rect.bottom() + 1):
                color = image.pixelColor(x, y)
                luminance = (
                    0.299 * color.red()
                    + 0.587 * color.green()
                    + 0.114 * color.blue()
                )
                dark += luminance < 80
                bright += luminance > 200
    if dark_text:
        assert dark > 10 and bright > dark, (dark, bright)
    else:
        assert bright > 10 and dark > bright, (dark, bright)


def test_invalid_saved_report_is_skipped(qtbot, service, clock):
    valid = _save(service, 4, [])
    service.save_report(breach.REPORT_KIND, {"bogus": True})

    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    assert dialog.tree.topLevelItemCount() == 1
    assert dialog.tree.topLevelItem(0).data(0, ROLE).id == valid.id


def test_delete_asks_and_answering_no_keeps_the_report(
    qtbot, service, clock, questions
):
    _save(service, 1, [])
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)
    questions["answer"] = QMessageBox.StandardButton.No

    dialog.delete_button.click()

    assert len(questions["asked"]) == 1
    assert len(service.reports("breach")) == 1
    assert dialog.tree.topLevelItemCount() == 1


def test_delete_answering_yes_removes_the_report(
    qtbot, service, clock, questions
):
    _save(service, 1, [])
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)
    questions["answer"] = QMessageBox.StandardButton.Yes

    dialog.delete_button.click()

    assert service.reports("breach") == []
    assert dialog.tree.topLevelItemCount() == 0
    assert dialog.empty_label.isVisibleTo(dialog)


def test_open_button_shows_the_report_and_chooses_its_credential(
    qtbot, service, clock, monkeypatch
):
    finding = _finding("Bank")
    _save(service, 2, [finding])
    opened = []

    class Choosing(BreachReportDialog):
        def exec(self, *args, **kwargs):
            opened.append(self.report)
            self.chosen = finding.credential_id
            return QDialog.DialogCode.Accepted

    monkeypatch.setattr(breach_dialogs, "BreachReportDialog", Choosing)
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    dialog.open_button.click()

    [report] = opened
    assert [item.name for item in report.found] == ["Bank"]
    assert dialog.chosen == finding.credential_id
    assert dialog.result() == QDialog.DialogCode.Accepted


def test_double_click_opens_the_report(qtbot, service, clock, monkeypatch):
    _save(service, 2, [_finding()])
    opened = []

    class Recording(BreachReportDialog):
        def exec(self, *args, **kwargs):
            opened.append(self)
            return QDialog.DialogCode.Rejected

    monkeypatch.setattr(breach_dialogs, "BreachReportDialog", Recording)
    dialog = BreachHistoryDialog(service)
    qtbot.addWidget(dialog)

    dialog.tree.itemDoubleClicked.emit(dialog.tree.topLevelItem(0), 0)

    assert len(opened) == 1
    assert dialog.chosen is None


def test_history_is_shown_from_the_tools_menu(
    make_window, service, clock, monkeypatch
):
    _save(service, 2, [])
    shown = []

    def exec_(self, *args, **kwargs):
        shown.append(self)
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(BreachHistoryDialog, "exec", exec_)

    make_window().show_breach_reports()

    [dialog] = shown
    assert dialog.tree.topLevelItemCount() == 1


# Menu items and icons


def test_leak_check_items_have_icons(make_window):
    window = make_window()

    assert not window.breach_action.icon().isNull()
    assert not window.breach_reports_action.icon().isNull()


@pytest.mark.parametrize("name", ["shield", "folder-open"])
def test_leak_check_icons_are_in_the_resources(name):
    assert QFile(f":/icons/{name}.svg").exists()


# Translations


LEAK_CONTEXTS = ("BreachReportDialog", "BreachHistoryDialog")
REQUIRED = {
    "BreachReportDialog": [
        "Leak check report",
        "Checked on {0}.",
        "Close",
        "Credential",
        "User name",
        "Found in leaks",
        "{0} times",
        "{0} of {1} passwords were found in known leaks.",
        "None of the {0} passwords was found in known leaks.",
    ],
    "BreachHistoryDialog": [
        "Saved leak reports",
        "Date",
        "Passwords checked",
        "Found in leaks",
        "There are no saved reports yet.",
        "Open",
        "Delete",
        "Close",
        "Delete this report for good?",
    ],
}


def _catalog(language: str) -> dict[tuple[str, str], tuple[str, str]]:
    """Return (context, source) -> (translation, type) of a catalog."""
    root = ET.parse(I18N / f"{language}.ts").getroot()
    result = {}
    for context in root.iter("context"):
        name = context.findtext("name")
        for message in context.iter("message"):
            translation = message.find("translation")
            result[(name, message.findtext("source"))] = (
                translation.text or "",
                translation.get("type", ""),
            )
    return result


# Words that a language writes exactly as English does ("Date" in French).
SAME_IN_LANGUAGE = {("fr", "Date")}


@pytest.mark.parametrize("language", ["pt_BR", "pt_PT", "es", "fr", "de"])
@pytest.mark.parametrize(
    ("context", "source"),
    [
        (context, source)
        for context, sources in REQUIRED.items()
        for source in sources
    ],
)
def test_leak_dialog_texts_are_translated(language, context, source):
    catalog = _catalog(language)

    assert (context, source) in catalog, f"{source!r} is missing"
    translation, kind = catalog[(context, source)]
    assert kind != "unfinished"
    assert translation.strip()
    if (language, source) not in SAME_IN_LANGUAGE:
        assert translation != source


@pytest.mark.parametrize("language", ["pt_BR", "pt_PT", "es", "fr", "de"])
def test_leak_check_menu_and_question_texts_are_translated(language):
    catalog = _catalog(language)
    menu_items = [
        "Leak check…",
        "Saved leak reports…",
        "Security audit…",
    ]
    for source in menu_items:
        translation, kind = catalog[("MainWindow", source)]
        assert kind != "unfinished"
        assert translation != source
    leak_texts = [
        (context, source)
        for context, source in catalog
        if context == "MainWindow"
        and (
            "Pwned" in source or "leak service could not be reached" in source
        )
    ]
    assert len(leak_texts) == 2
    for key in leak_texts:
        translation, kind = catalog[key]
        assert kind != "unfinished"
        assert translation != key[1]


@pytest.mark.parametrize("language", ["pt_BR", "pt_PT", "es", "fr", "de"])
def test_leak_texts_compile_into_the_translator(qapp, install, language):
    install(language)

    for context, sources in REQUIRED.items():
        for source in sources:
            translated = QCoreApplication.translate(context, source)
            if (language, source) in SAME_IN_LANGUAGE:
                continue
            assert translated != source, f"{source!r} is not compiled"


def test_leak_menu_texts_in_portuguese(qapp, install, make_window):
    install("pt_BR")
    window = make_window()

    assert window.breach_action.text() == "Verificar vazamentos…"
    assert window.breach_reports_action.text() == (
        "Relatórios de vazamentos salvos…"
    )
    assert window.tools_menu.actions()[0].text() == "Auditoria de segurança…"


def test_leak_menu_texts_in_spanish(qapp, install, make_window):
    install("es")
    window = make_window()

    assert window.breach_action.text() == "Comprobar filtraciones…"
    assert window.breach_reports_action.text() == (
        "Informes de filtraciones guardados…"
    )
