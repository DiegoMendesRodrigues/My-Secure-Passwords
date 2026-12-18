"""Tests of the security audit window and its entry in the File menu."""

import uuid
from pathlib import Path

import pytest
from PySide6.QtWidgets import QDialog, QLabel, QTreeWidgetItem

from my_secure_passwords.core import audit
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views.audit_dialog import AuditDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
STRONG = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"
WEAK = "123456"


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


def _item(name: str, username: str = "ana", **values) -> audit.Item:
    return audit.Item(uuid.uuid4(), name, username, **values)


def _report(**sections) -> audit.AuditReport:
    values = {"total": 4, "score": 75, "grade": audit.GOOD}
    values.update(sections)
    return audit.AuditReport(**values)


def _top_titles(dialog: AuditDialog) -> list[str]:
    tree = dialog.tree
    return [
        tree.topLevelItem(row).text(0)
        for row in range(tree.topLevelItemCount())
    ]


def _section(dialog: AuditDialog, title: str) -> QTreeWidgetItem:
    for row in range(dialog.tree.topLevelItemCount()):
        item = dialog.tree.topLevelItem(row)
        if item.text(0).startswith(title):
            return item
    raise AssertionError(f"no section {title!r}")


def _leaf_texts(item: QTreeWidgetItem) -> list[str]:
    return [item.child(row).text(0) for row in range(item.childCount())]


# The dialog


def test_dialog_title_is_security_audit(qtbot):
    dialog = AuditDialog(_report())
    qtbot.addWidget(dialog)
    assert dialog.windowTitle() == "Security audit"


def test_score_is_shown_out_of_one_hundred(qtbot):
    dialog = AuditDialog(_report(score=82))
    qtbot.addWidget(dialog)
    assert dialog.score_label.text() == "82 / 100"
    assert dialog.bar.value() == 82


@pytest.mark.parametrize(
    ("grade", "text"),
    [
        (audit.EXCELLENT, "Excellent"),
        (audit.GOOD, "Good"),
        (audit.FAIR, "Fair"),
        (audit.POOR, "Poor"),
        (audit.NONE, "No passwords to check"),
    ],
)
def test_grade_has_its_own_text(qtbot, grade, text):
    dialog = AuditDialog(_report(grade=grade))
    qtbot.addWidget(dialog)
    assert dialog.grade_label.text() == text


def test_summary_counts_the_credentials_checked(qtbot):
    dialog = AuditDialog(_report(total=7))
    qtbot.addWidget(dialog)
    assert dialog.summary.text() == (
        "7 credentials with a password were checked."
    )


def test_empty_report_has_no_sections(qtbot):
    dialog = AuditDialog(_report(total=0, score=100, grade=audit.NONE))
    qtbot.addWidget(dialog)
    assert dialog.tree.topLevelItemCount() == 0


def test_only_sections_with_findings_are_shown(qtbot):
    report = _report(weak=[_item("Bank", score=2)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    assert _top_titles(dialog) == ["Weak passwords (1)"]


def test_weak_row_shows_name_user_name_and_strength(qtbot):
    report = _report(weak=[_item("Bank", "ana", score=2)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    row = _section(dialog, "Weak passwords").child(0)
    assert row.text(0) == "Bank"
    assert row.text(1) == "ana"
    assert row.text(2) == "Strength 2 of 10"


def test_old_row_shows_the_days_without_change(qtbot):
    report = _report(old=[_item("Mail", days=400)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    row = _section(dialog, "Old passwords").child(0)
    assert row.text(2) == "Not changed for 400 days"


def test_expired_row_shows_the_days_ago(qtbot):
    report = _report(expired=[_item("Card", days=3)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    row = _section(dialog, "Expired").child(0)
    assert row.text(2) == "Expired 3 days ago"


def test_expiring_row_shows_the_days_left(qtbot):
    report = _report(expiring=[_item("Key", days=10)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    row = _section(dialog, "About to expire").child(0)
    assert row.text(2) == "Expires in 10 days"


def test_reused_passwords_are_grouped_under_their_section(qtbot):
    group = [_item("Mail"), _item("Shop")]
    dialog = AuditDialog(_report(reused=[group]))
    qtbot.addWidget(dialog)
    section = _section(dialog, "Reused passwords")
    assert section.text(0) == "Reused passwords (2)"
    assert section.childCount() == 1
    assert section.child(0).text(0) == "Same password in 2 credentials"
    assert _leaf_texts(section.child(0)) == ["Mail", "Shop"]


def test_every_section_shows_its_count(qtbot):
    report = _report(
        weak=[_item("A", score=1)],
        old=[_item("B", days=400), _item("C", days=500)],
        expired=[_item("D", days=1)],
        expiring=[_item("E", days=2)],
    )
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    assert _top_titles(dialog) == [
        "Weak passwords (1)",
        "Old passwords (2)",
        "Expired (1)",
        "About to expire (1)",
    ]


def test_hint_says_that_nothing_is_saved(qtbot):
    dialog = AuditDialog(_report())
    qtbot.addWidget(dialog)
    texts = [label.text() for label in dialog.findChildren(QLabel)]
    assert any("Nothing here is saved" in text for text in texts)


def test_dialog_shows_no_password(qtbot):
    report = _report(weak=[_item("A", score=1)])
    dialog = AuditDialog(report)
    qtbot.addWidget(dialog)
    shown = [dialog.score_label.text(), dialog.summary.text()]
    for row in range(dialog.tree.topLevelItemCount()):
        top = dialog.tree.topLevelItem(row)
        shown += [top.text(column) for column in range(3)]
        shown += [
            top.child(child).text(column)
            for child in range(top.childCount())
            for column in range(3)
        ]
    for secret in (WEAK, STRONG):
        assert all(secret not in text for text in shown)


# Choosing a credential


def test_double_click_on_a_credential_chooses_it(qtbot):
    item = _item("Bank", score=2)
    dialog = AuditDialog(_report(weak=[item]))
    qtbot.addWidget(dialog)
    row = _section(dialog, "Weak passwords").child(0)
    dialog.tree.itemDoubleClicked.emit(row, 0)
    assert dialog.chosen == item.credential_id
    assert dialog.result() == QDialog.DialogCode.Accepted


def test_double_click_on_a_reused_credential_chooses_it(qtbot):
    first = _item("Mail")
    dialog = AuditDialog(_report(reused=[[first, _item("Shop")]]))
    qtbot.addWidget(dialog)
    group = _section(dialog, "Reused passwords").child(0)
    dialog.tree.itemDoubleClicked.emit(group.child(0), 0)
    assert dialog.chosen == first.credential_id


def test_double_click_on_a_section_chooses_nothing(qtbot):
    dialog = AuditDialog(_report(weak=[_item("Bank", score=2)]))
    qtbot.addWidget(dialog)
    dialog.tree.itemDoubleClicked.emit(_section(dialog, "Weak"), 0)
    assert dialog.chosen is None


def test_double_click_on_a_reused_group_chooses_nothing(qtbot):
    dialog = AuditDialog(_report(reused=[[_item("A"), _item("B")]]))
    qtbot.addWidget(dialog)
    group = _section(dialog, "Reused passwords").child(0)
    dialog.tree.itemDoubleClicked.emit(group, 0)
    assert dialog.chosen is None


def test_close_button_closes_without_a_choice(qtbot):
    dialog = AuditDialog(_report(weak=[_item("Bank", score=2)]))
    qtbot.addWidget(dialog)
    dialog.reject()
    assert dialog.chosen is None


# The window


@pytest.fixture
def repository(tmp_path: Path):
    storage = SqliteRepository.create(tmp_path / "vault.msp")
    yield storage
    storage.close()


@pytest.fixture
def service(repository, kdf) -> VaultService:
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def board():
    return _FakeBoard()


@pytest.fixture
def window(qtbot, service, board):
    session = Session(service)
    shown = MainWindow(session, SecretClipboard(clipboard=board))
    qtbot.addWidget(shown)
    shown.show()
    qtbot.waitExposed(shown)
    yield shown
    shown.wipe()


def _recorded_exec(monkeypatch, choose=None):
    """Replace ``exec`` of the audit window; keep the instances it shows."""
    shown = []

    def fake_exec(self, *args, **kwargs):
        shown.append(self)
        if choose is not None:
            self.chosen = choose()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AuditDialog, "exec", fake_exec)
    return shown


def test_tools_menu_starts_with_the_security_audit_item(window):
    assert window.audit_action.text() == "Security audit…"
    actions = window.tools_menu.actions()
    assert actions[0] is window.audit_action
    assert actions[1].isSeparator()
    assert actions[2:4] == [window.breach_action, window.breach_reports_action]
    assert actions[4].isSeparator()
    assert actions[5] is window.ssh_agent_action
    assert actions[6] is window.browser_action
    assert len(actions) == 7


def test_file_menu_does_not_have_the_security_audit_item(window):
    assert window.audit_action not in window.file_menu.actions()
    assert all(
        action.text() != "Security audit…"
        for action in window.file_menu.actions()
    )


def test_show_audit_passes_the_report_of_the_vault(
    service, window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    category = service.categories()[0]
    service.add_credential(
        category.id, "Weak", ICON_NAMES[0], password=WEAK, username="ana"
    )
    service.add_credential(
        category.id, "Strong", ICON_NAMES[0], password=STRONG
    )
    shown = _recorded_exec(monkeypatch)

    window.show_audit()

    [dialog] = shown
    assert dialog.report.total == 2
    assert [item.name for item in dialog.report.weak] == ["Weak"]


def test_show_audit_of_an_empty_vault_has_no_grade(window, monkeypatch):
    shown = _recorded_exec(monkeypatch)
    window.show_audit()
    [dialog] = shown
    assert dialog.grade_label.text() == "No passwords to check"


def test_show_audit_opens_the_chosen_credential(service, window, monkeypatch):
    service.add_category("Bank", ICON_NAMES[0])
    category = service.categories()[0]
    weak = service.add_credential(
        category.id, "Weak", ICON_NAMES[0], password=WEAK
    )
    _recorded_exec(monkeypatch, choose=lambda: weak.id)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential.id),
    )

    window.show_audit()

    assert edited == [weak.id]


def test_show_audit_without_a_choice_edits_nothing(
    service, window, monkeypatch
):
    service.add_category("Bank", ICON_NAMES[0])
    category = service.categories()[0]
    service.add_credential(category.id, "Weak", ICON_NAMES[0], password=WEAK)
    _recorded_exec(monkeypatch)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential.id),
    )

    window.show_audit()

    assert edited == []


def test_show_audit_ignores_an_id_that_is_not_in_the_vault(
    window, monkeypatch
):
    _recorded_exec(monkeypatch, choose=uuid.uuid4)
    edited = []
    monkeypatch.setattr(
        MainWindow,
        "_edit_credential_dialog",
        lambda self, credential: edited.append(credential.id),
    )

    window.show_audit()

    assert edited == []
