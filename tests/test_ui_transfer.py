"""Tests of the import, export, backup and restore dialogs.

Every file dialog and message box is replaced, so no real dialog opens and
the files are written only inside ``tmp_path``.
"""

import os
from datetime import date
from pathlib import Path

import pytest
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QInputDialog,
    QMessageBox,
    QWidget,
)

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core import backup, credential_table
from my_secure_passwords.core.credential_table import (
    FIELDS,
    SKIPPED_DUPLICATE,
    SKIPPED_NO_NAME,
    SKIPPED_NO_USERNAME,
    ImportReport,
    Skipped,
)
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    VaultService,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import resources_rc  # noqa: F401
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.views import transfer
from my_secure_passwords.ui.views.import_dialog import ImportMappingDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
EXPORT_WARNING = (
    "The file will contain every password in clear text, and anyone who "
    "gets it can read them. Delete it as soon as you no longer need it."
    "\n\nExport anyway?"
)
EXPORT_WARNING_PT = (
    "O arquivo conterá todas as senhas em texto claro, e qualquer pessoa "
    "que o obtenha poderá lê-las. Apague-o assim que não precisar mais "
    "dele.\n\nExportar mesmo assim?"
)
EXPORT_WARNING_ES = (
    "El archivo contendrá todas las contraseñas en texto claro, y "
    "cualquiera que lo obtenga podrá leerlas. Bórrelo en cuanto ya no lo "
    "necesite.\n\n¿Exportar de todos modos?"
)
FAILED = "The file could not be read or written."
NOT_OVERWRITTEN = (
    "Choose a file name that does not exist yet. An existing vault is "
    "never overwritten."
)
VAULT_TYPE = "My Secure Passwords (*.msp)"


class Dialogs:
    """Answer the questions of the dialogs and keep what was asked."""

    def __init__(self) -> None:
        self.open_answer = ("", "")
        self.save_answer = ("", "")
        self.text_answer = ("", False)
        self.confirm_answer = QMessageBox.StandardButton.Yes
        self.folders: list[str] = []
        self.suggestions: list[str] = []
        self.warnings: list[str] = []
        self.informations: list[str] = []
        self.password_asked = 0
        # The mapping dialog: None keeps the guessed columns, a dict sets
        # the column of each field (missing fields get no column).
        self.mapping_choice: dict[str, int] | None = None
        self.mapping_cancel = False
        self.fallback_label: str | None = None
        self.mapping_dialogs: list[ImportMappingDialog] = []

    def exec_mapping(self, dialog: ImportMappingDialog) -> int:
        """Answer the mapping dialog as the test chose, without a modal."""
        self.mapping_dialogs.append(dialog)
        if self.mapping_cancel:
            return QDialog.DialogCode.Rejected
        if self.mapping_choice is not None:
            for name in FIELDS:
                combo = dialog._combos[name]
                index = self.mapping_choice.get(name, -1)
                combo.setCurrentIndex(combo.findData(index))
        if self.fallback_label is not None:
            dialog.fallback.setCurrentIndex(
                dialog.fallback.findText(self.fallback_label)
            )
        return QDialog.DialogCode.Accepted

    def get_open_file_name(self, parent, caption, folder="", *args, **kwargs):
        """Answer the open dialog and record the folder it starts in."""
        self.folders.append(folder)
        return self.open_answer

    def get_save_file_name(
        self, parent, caption, suggestion="", *args, **kwargs
    ):
        """Answer the save dialog and record the suggested name."""
        self.suggestions.append(suggestion)
        return self.save_answer

    def get_text(self, parent, caption, label, *args, **kwargs):
        """Answer the password question."""
        self.password_asked += 1
        return self.text_answer

    def warning(self, parent, title, text, *args, **kwargs):
        """Record a warning; the answer is the confirmation button."""
        self.warnings.append(text)
        return self.confirm_answer

    def information(self, parent, title, text, *args, **kwargs):
        """Record a message that only needs to be read."""
        self.informations.append(text)
        return QMessageBox.StandardButton.Ok


class _FakeBoard:
    """Stand-in for the system clipboard, which is never touched."""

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


@pytest.fixture(autouse=True)
def dialogs(monkeypatch) -> Dialogs:
    """Replace the dialogs of the module, so none opens for real."""
    answers = Dialogs()
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", answers.get_open_file_name
    )
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", answers.get_save_file_name
    )
    monkeypatch.setattr(QInputDialog, "getText", answers.get_text)
    monkeypatch.setattr(QMessageBox, "warning", answers.warning)
    monkeypatch.setattr(QMessageBox, "information", answers.information)

    def exec_mapping(dialog):
        return answers.exec_mapping(dialog)

    monkeypatch.setattr(ImportMappingDialog, "exec", exec_mapping)
    return answers


@pytest.fixture
def parent(qtbot) -> QWidget:
    widget = QWidget()
    qtbot.addWidget(widget)
    return widget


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
def service(tmp_path: Path, kdf: KdfParams):
    """Return an unlocked vault with one category and two credentials."""
    repository = SqliteRepository.create(tmp_path / "source.msp")
    vault = VaultService.create(repository, PASSWORD, kdf)
    _fill(vault)
    yield vault
    repository.close()


@pytest.fixture
def board() -> _FakeBoard:
    return _FakeBoard()


def _fill(vault: VaultService) -> None:
    work = vault.add_category("Work", DEFAULT_CATEGORY_ICON)
    vault.add_credential(
        work.id,
        "Mail",
        DEFAULT_CREDENTIAL_ICON,
        username="alice",
        password="s3cret",
    )
    vault.add_credential(
        work.id,
        "Bank",
        DEFAULT_CREDENTIAL_ICON,
        username="bob",
        password="hunter2",
    )


def _snapshot(folder: Path) -> list[str]:
    """Return the names of the files of a folder."""
    return sorted(item.name for item in folder.iterdir())


def _create_vault(path: Path, kdf: KdfParams) -> None:
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()


def _contents(path: Path) -> tuple[list[str], list[tuple[str, str, str]]]:
    """Unlock a vault file and return its categories and credentials."""
    repository = SqliteRepository.open(path)
    try:
        vault = VaultService.unlock(repository, PASSWORD)
        categories = sorted(item.name for item in vault.categories())
        credentials = []
        for category in vault.categories():
            for item in vault.credentials(category.id):
                credentials.append((item.name, item.username, item.password))
        return categories, sorted(credentials)
    finally:
        repository.close()


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def _reports(folder: Path, stem: str) -> list[Path]:
    """Return the import reports written for the file named ``stem``."""
    return sorted(folder.glob(f"{stem} - import report *.txt"))


def _backup(dialogs: Dialogs, parent: QWidget, service, folder: Path) -> Path:
    """Save a backup of the vault in ``folder`` and return its path."""
    dialogs.save_answer = (str(folder / "backup"), transfer.BACKUP_FILTER)
    path = transfer.backup_vault(parent, service)
    assert path is not None
    return path


def _restore_answers(
    dialogs: Dialogs, backup_path: Path, target: Path, password=PASSWORD
) -> None:
    """Answer the three questions of a restoration."""
    dialogs.open_answer = (str(backup_path), transfer.BACKUP_FILTER)
    dialogs.text_answer = (password, True)
    dialogs.save_answer = (str(target), VAULT_TYPE)


def _window(qtbot, service, board) -> MainWindow:
    window = MainWindow(Session(service), SecretClipboard(clipboard=board))
    qtbot.addWidget(window)
    return window


def _file_menu(window: MainWindow):
    return window.menuBar().actions()[0].menu()


def _menu_texts(menu) -> list[str]:
    return [action.text() for action in menu.actions()]


# Export


def test_export_asks_first_and_writes_nothing_when_refused(
    dialogs, parent, service, tmp_path
):
    dialogs.confirm_answer = QMessageBox.StandardButton.No
    before = _snapshot(tmp_path)

    assert transfer.export_credentials(parent, service) is None

    assert dialogs.warnings == [EXPORT_WARNING]
    assert dialogs.suggestions == []
    assert _snapshot(tmp_path) == before


def test_export_csv_writes_every_credential(
    dialogs, parent, service, tmp_path
):
    target = tmp_path / "out.csv"
    dialogs.save_answer = (str(target), "CSV (*.csv)")

    assert transfer.export_credentials(parent, service) == 2

    rows = credential_table.read_file(target)
    assert rows[0][0] == "Category"
    assert [row[2] for row in rows[1:]] == ["Bank", "Mail"]
    assert rows[2][6] == "s3cret"
    assert len(dialogs.informations) == 1
    assert dialogs.informations[0].startswith("2 credentials were exported")


def test_export_xlsx_when_the_filter_is_excel_and_no_extension(
    dialogs, parent, service, tmp_path
):
    dialogs.save_answer = (str(tmp_path / "out"), "Excel (*.xlsx)")

    assert transfer.export_credentials(parent, service) == 2

    assert not (tmp_path / "out").exists()
    rows = credential_table.read_file(tmp_path / "out.xlsx")
    assert [row[2] for row in rows[1:]] == ["Bank", "Mail"]


def test_export_extension_wins_over_the_chosen_filter(
    dialogs, parent, service, tmp_path
):
    dialogs.save_answer = (str(tmp_path / "out.csv"), "Excel (*.xlsx)")

    assert transfer.export_credentials(parent, service) == 2

    assert (tmp_path / "out.csv").exists()
    assert not (tmp_path / "out.csv.xlsx").exists()
    assert not (tmp_path / "out.xlsx").exists()


def test_export_warns_when_the_folder_does_not_exist(
    dialogs, parent, service, tmp_path
):
    missing = tmp_path / "missing" / "out.csv"
    dialogs.save_answer = (str(missing), "CSV (*.csv)")

    assert transfer.export_credentials(parent, service) is None

    assert dialogs.warnings == [EXPORT_WARNING, FAILED]
    assert not missing.exists()


def test_export_is_cancelled_at_the_save_dialog(
    dialogs, parent, service, tmp_path
):
    before = _snapshot(tmp_path)

    assert transfer.export_credentials(parent, service) is None

    assert len(dialogs.suggestions) == 1
    assert _snapshot(tmp_path) == before
    assert dialogs.informations == []


# Import


def test_import_adds_the_credentials_of_the_chosen_file(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\n"
        b"Home,Netflix,carol,pw1\n"
        b"Home,Gym,dave,pw2\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    report = transfer.import_credentials(parent, service)

    assert report == ImportReport(
        credentials=2,
        categories=1,
        imported=[
            credential_table.Imported(2, "Netflix", "Home", "", "carol"),
            credential_table.Imported(3, "Gym", "Home", "", "dave"),
        ],
    )
    names = sorted(item.name for item in service.categories())
    assert names == ["Home", "Work"]
    (report_path,) = _reports(tmp_path, "list")
    assert dialogs.informations == [
        "2 credentials imported, 1 categories created.\n\n"
        f"A report was saved to {report_path}.\n\n"
        "The file holds passwords in clear text; delete it if you no "
        "longer need it."
    ]


def test_import_summary_counts_the_skipped_rows(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Name,User name,Password\nMail,alice,pw\n,bob,pw\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    report = transfer.import_credentials(parent, service)

    assert report.credentials == 1
    assert report.skipped == [Skipped(3, SKIPPED_NO_NAME)]
    assert "1 rows were not imported." in dialogs.informations[0]
    assert "(lines" not in dialogs.informations[0]


def test_importing_the_same_file_twice_adds_nothing_the_second_time(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\nHome,Netflix,carol,pw1\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    first = transfer.import_credentials(parent, service)
    second = transfer.import_credentials(parent, service)

    assert first.credentials == 1
    assert first.categories == 1
    assert second == ImportReport(
        credentials=0,
        categories=0,
        skipped=[Skipped(2, SKIPPED_DUPLICATE, "Netflix")],
    )
    home = [item for item in service.categories() if item.name == "Home"]
    assert len(service.credentials(home[0].id)) == 1


def test_row_without_user_name_is_reported_in_the_report_file(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Name,User name,Password\nMail,,pw\nBank,ann,pw\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    report = transfer.import_credentials(parent, service)

    assert report.skipped == [Skipped(2, SKIPPED_NO_USERNAME, "Mail")]
    (report_path,) = _reports(tmp_path, "list")
    text = report_path.read_text(encoding="utf-8")
    assert "line 2: Mail - no user name" in text


def test_import_summary_does_not_list_the_skipped_lines():
    report = ImportReport(
        credentials=0,
        categories=0,
        skipped=[Skipped(line, SKIPPED_NO_NAME) for line in range(2, 15)],
    )

    text = transfer.import_summary(report, None)

    assert "13 rows were not imported." in text
    assert "lines" not in text
    assert "…" not in text


def test_import_summary_names_the_report_when_it_was_saved(tmp_path):
    report_path = tmp_path / "list - import report 20260101-101010.txt"
    text = transfer.import_summary(ImportReport(credentials=1), report_path)

    assert f"A report was saved to {report_path}." in text
    assert "could not be saved" not in text


def test_import_of_an_invalid_file_warns_and_returns_none(
    dialogs, parent, service, tmp_path
):
    source = _write(tmp_path / "bad.csv", b"hello\nworld\n")
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    assert transfer.import_credentials(parent, service) is None

    assert len(dialogs.warnings) == 1
    assert dialogs.informations == []
    assert [item.name for item in service.categories()] == ["Work"]


def test_import_cancel_does_nothing(dialogs, parent, service):
    assert transfer.import_credentials(parent, service) is None

    assert dialogs.warnings == []
    assert dialogs.informations == []
    assert [item.name for item in service.categories()] == ["Work"]


def test_import_without_category_column_uses_the_fallback(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv", b"Name,User name,Password\nMail,alice,pw\n"
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    names = sorted(item.name for item in service.categories())
    assert names == ["Imported", "Work"]


def test_import_summary_text_is_plain_when_nothing_is_skipped(tmp_path):
    report_path = tmp_path / "list - import report.txt"
    text = transfer.import_summary(
        ImportReport(credentials=3, categories=0), report_path
    )

    assert text.startswith("3 credentials imported, 0 categories created.")
    assert "not imported" not in text
    assert "could not be saved" not in text


def test_import_report_is_written_next_to_the_imported_file(
    dialogs, parent, service, tmp_path
):
    folder = tmp_path / "exports"
    folder.mkdir()
    source = _write(
        folder / "list.csv",
        b"Category,Name,User name,Password\n"
        b"Home,Netflix,carol,pw1\n"
        b",,dave,pw2\n"
        b"Home,Netflix,carol,pw1\n"
        b"Home,Gym,,pw3\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (report_path,) = _reports(folder, "list")
    assert report_path.parent == folder
    text = report_path.read_text(encoding="utf-8")
    assert "1 credentials imported, 1 categories created." in text
    assert "Imported (1)" in text
    assert "  line 2: Netflix [Home | carol]" in text
    assert "Not imported (3)" in text
    assert "line 3: - no name" in text
    assert "line 4: Netflix - already in the vault" in text
    assert "line 5: Gym - no user name" in text
    assert "Passwords are not written in this report." in text


def test_import_report_never_contains_a_password(
    dialogs, parent, service, tmp_path
):
    secret = "Tr0ub4dor-SECRET-42"
    source = _write(
        tmp_path / "list.csv",
        (
            "Category,Name,User name,Password\n"
            f"Home,Netflix,carol,{secret}\n"
            f"Home,Gym,dave,{secret}\n"
            f"Home,,erin,{secret}\n"
        ).encode(),
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (report_path,) = _reports(tmp_path, "list")
    assert secret not in report_path.read_text(encoding="utf-8")
    assert secret not in dialogs.informations[0]


def test_import_report_lists_the_password_free_fields_of_each_row(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Category,Subcategory,Name,URL,User name,Password\n"
        b"Home,,Netflix,https://n.example,carol,pw1\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (report_path,) = _reports(tmp_path, "list")
    text = report_path.read_text(encoding="utf-8")
    assert "  line 2: Netflix [Home | carol | https://n.example]" in text


def test_import_report_is_translated_to_portuguese(
    dialogs, parent, service, tmp_path, install
):
    install("pt_BR")
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\n"
        b"Home,Netflix,carol,pw1\n"
        b",,dave,pw2\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (report_path,) = _reports(tmp_path, "list")
    text = report_path.read_text(encoding="utf-8")
    assert text.startswith("Relatório de importação\n")
    assert "Importadas (1)" in text
    assert "Não importadas (1)" in text
    assert "linha 3: - sem nome" in text
    assert "As senhas não são gravadas neste relatório." in text
    assert "Relatório de importação" not in text.split("\n", 1)[1]


def test_import_report_is_translated_in_the_summary_too(
    dialogs, parent, service, tmp_path, install
):
    install("es")
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\nHome,Netflix,carol,pw1\n,,x,y\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (report_path,) = _reports(tmp_path, "list")
    assert dialogs.informations[0].startswith(
        "1 credenciales importadas, 1 categorías creadas."
    )
    assert "1 filas no se importaron." in dialogs.informations[0]
    assert f"Se guardó un informe en {report_path}." in dialogs.informations[0]


def test_report_that_cannot_be_written_does_not_stop_the_import(
    dialogs, parent, service, tmp_path, monkeypatch
):
    def refuse(path, data):
        raise OSError("the folder is read-only")

    monkeypatch.setattr(credential_table, "write_private", refuse)
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\nHome,Netflix,carol,pw1\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    report = transfer.import_credentials(parent, service)

    assert report.credentials == 1
    home = [item for item in service.categories() if item.name == "Home"]
    assert [item.name for item in service.credentials(home[0].id)] == [
        "Netflix"
    ]
    assert _reports(tmp_path, "list") == []
    assert "The report could not be saved." in dialogs.informations[0]
    assert "A report was saved" not in dialogs.informations[0]


def test_cancelled_mapping_imports_nothing_and_writes_no_report(
    dialogs, parent, service, tmp_path
):
    dialogs.mapping_cancel = True
    source = _write(
        tmp_path / "list.csv",
        b"Category,Name,User name,Password\nHome,Netflix,carol,pw1\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")
    before = sorted(item.name for item in service.categories())

    assert transfer.import_credentials(parent, service) is None

    assert len(dialogs.mapping_dialogs) == 1
    assert sorted(item.name for item in service.categories()) == before
    assert _reports(tmp_path, "list") == []
    assert dialogs.informations == []
    assert dialogs.warnings == []


def test_mapping_dialog_starts_with_the_detected_columns(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Name,User name,Password,URL\nMail,alice,pw,https://m.example\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    (dialog,) = dialogs.mapping_dialogs
    assert dialog.mapping() == {
        "name": 0,
        "username": 1,
        "password": 2,
        "url": 3,
    }
    assert dialog.fallback_id() is None


def test_mapping_chosen_by_the_user_decides_the_columns(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Who,Pwd,Site,Login\nann,pw1,Mail,alice\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")
    dialogs.mapping_choice = {"name": 2, "username": 3, "password": 1}

    report = transfer.import_credentials(parent, service)

    assert report.credentials == 1
    imported = [
        item for item in service.categories() if item.name == "Imported"
    ]
    credentials = service.credentials(imported[0].id)
    assert [
        (item.name, item.username, item.password) for item in credentials
    ] == [("Mail", "alice", "pw1")]


def test_category_chosen_for_rows_without_one_gets_them(
    dialogs, parent, service, tmp_path
):
    source = _write(
        tmp_path / "list.csv",
        b"Name,User name,Password\nShop,bob,pw\n",
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")
    dialogs.fallback_label = "Work"

    report = transfer.import_credentials(parent, service)

    assert report.categories == 0
    assert "Imported" not in [item.name for item in service.categories()]
    work = [item for item in service.categories() if item.name == "Work"]
    names = sorted(item.name for item in service.credentials(work[0].id))
    assert names == ["Bank", "Mail", "Shop"]


def test_file_with_only_a_header_warns_and_opens_no_mapping(
    dialogs, parent, service, tmp_path
):
    source = _write(tmp_path / "list.csv", b"Name,User name,Password\n")
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    assert transfer.import_credentials(parent, service) is None

    assert len(dialogs.warnings) == 1
    assert dialogs.mapping_dialogs == []
    assert _reports(tmp_path, "list") == []


def test_main_window_import_uses_the_mapping_the_user_chose(
    qtbot, dialogs, service, board, tmp_path
):
    source = _write(
        tmp_path / "list.csv", b"Who,Pwd,Site,Login\nann,pw1,Mail,alice\n"
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")
    dialogs.mapping_choice = {"name": 2, "username": 3, "password": 1}
    window = _window(qtbot, service, board)

    window.import_action.trigger()

    imported = [
        item for item in service.categories() if item.name == "Imported"
    ]
    assert len(imported) == 1
    names = [item.name for item in service.credentials(imported[0].id)]
    assert names == ["Mail"]
    assert len(_reports(tmp_path, "list")) == 1
    assert len(dialogs.informations) == 1


# Backup


def test_backup_suggests_a_dated_name_with_the_extension(
    dialogs, parent, service
):
    assert transfer.backup_vault(parent, service) is None

    suggested = Path(dialogs.suggestions[0])
    assert suggested.name == (f"{APP_NAME} {date.today():%Y-%m-%d}.mspbackup")


def test_backup_adds_the_extension_and_writes_the_file(
    dialogs, parent, service, tmp_path
):
    dialogs.save_answer = (str(tmp_path / "copy"), transfer.BACKUP_FILTER)

    path = transfer.backup_vault(parent, service)

    assert path == tmp_path / "copy.mspbackup"
    contents = backup.open_backup(path.read_bytes(), PASSWORD)
    assert len(contents.records) == 3
    assert "master password" in dialogs.informations[0]


def test_backup_keeps_an_extension_already_given(
    dialogs, parent, service, tmp_path
):
    dialogs.save_answer = (
        str(tmp_path / "copy.mspbackup"),
        transfer.BACKUP_FILTER,
    )

    assert transfer.backup_vault(parent, service) == (
        tmp_path / "copy.mspbackup"
    )


@pytest.mark.parametrize("failing", ["write", "replace"])
def test_backup_leaves_no_temporary_file_when_writing_fails(
    dialogs, parent, service, tmp_path, monkeypatch, failing
):
    dialogs.save_answer = (str(tmp_path / "copy"), transfer.BACKUP_FILTER)
    before = _snapshot(tmp_path)

    if failing == "write":
        original = Path.write_bytes

        def partial_write(self, data):
            original(self, data[: len(data) // 2])
            raise OSError("disk full")

        monkeypatch.setattr(Path, "write_bytes", partial_write)
    else:

        def broken_replace(source, target):
            raise OSError("disk full")

        monkeypatch.setattr(os, "replace", broken_replace)

    assert transfer.backup_vault(parent, service) is None

    assert dialogs.warnings == [FAILED]
    assert _snapshot(tmp_path) == before


def test_backup_cancel_writes_nothing(dialogs, parent, service, tmp_path):
    before = _snapshot(tmp_path)

    assert transfer.backup_vault(parent, service) is None

    assert _snapshot(tmp_path) == before
    assert dialogs.informations == []
    assert dialogs.warnings == []


# Restore


def test_backup_and_restore_round_trip(dialogs, parent, service, tmp_path):
    backup_path = _backup(dialogs, parent, service, tmp_path)
    target = tmp_path / "restored.msp"
    _restore_answers(dialogs, backup_path, target)

    restored = transfer.restore_backup(parent, tmp_path)

    assert restored == target
    assert _contents(target) == (
        ["Work"],
        [("Bank", "bob", "hunter2"), ("Mail", "alice", "s3cret")],
    )
    assert "The backup was restored to" in dialogs.informations[-1]


def test_restore_with_wrong_password_warns_and_removes_the_new_file(
    dialogs, parent, service, tmp_path
):
    backup_path = _backup(dialogs, parent, service, tmp_path)
    before = _snapshot(tmp_path)
    _restore_answers(
        dialogs, backup_path, tmp_path / "restored.msp", password="wrong"
    )

    assert transfer.restore_backup(parent, tmp_path) is None

    assert len(dialogs.warnings) == 1
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("kind", ["junk", "tampered"])
def test_damaged_backup_warns_and_leaves_nothing_on_disk(
    dialogs, parent, service, tmp_path, kind
):
    backup_path = _backup(dialogs, parent, service, tmp_path)
    if kind == "junk":
        broken = _write(tmp_path / "junk.mspbackup", b"not a backup")
    else:
        data = bytearray(backup_path.read_bytes())
        data[len(data) // 2] ^= 0xFF
        broken = _write(tmp_path / "tampered.mspbackup", bytes(data))
    before = _snapshot(tmp_path)
    _restore_answers(dialogs, broken, tmp_path / "restored.msp")

    assert transfer.restore_backup(parent, tmp_path) is None

    assert len(dialogs.warnings) == 1
    assert _snapshot(tmp_path) == before


def test_restore_never_overwrites_an_existing_vault(
    dialogs, parent, service, kdf, tmp_path
):
    existing = tmp_path / "existing.msp"
    _create_vault(existing, kdf)
    original = existing.read_bytes()
    backup_path = _backup(dialogs, parent, service, tmp_path)
    _restore_answers(dialogs, backup_path, existing)

    assert transfer.restore_backup(parent, tmp_path) is None

    assert dialogs.warnings == [NOT_OVERWRITTEN]
    assert existing.read_bytes() == original


@pytest.mark.parametrize("step", ["file", "password", "empty", "target"])
def test_restore_is_cancelled_at_any_step(
    dialogs, parent, service, tmp_path, step
):
    backup_path = _backup(dialogs, parent, service, tmp_path)
    _restore_answers(dialogs, backup_path, tmp_path / "restored.msp")
    if step == "file":
        dialogs.open_answer = ("", "")
    elif step == "password":
        dialogs.text_answer = ("", False)
    elif step == "empty":
        dialogs.text_answer = ("", True)
    else:
        dialogs.save_answer = ("", "")
    before = _snapshot(tmp_path)

    assert transfer.restore_backup(parent, tmp_path) is None

    assert dialogs.warnings == []
    assert _snapshot(tmp_path) == before


# Main window menu


def test_file_menu_has_the_import_export_and_backup_actions(
    qtbot, service, board
):
    window = _window(qtbot, service, board)
    menu = _file_menu(window)

    assert _menu_texts(menu) == [
        "Import credentials…",
        "Export credentials…",
        "",
        "Back up the vault…",
        "",
        "Move the vault to the web service…",
        "",
        "Trash…",
        "",
        "Preferences…",
    ]
    assert menu.actions()[0] is window.import_action
    assert menu.actions()[1] is window.export_action
    assert menu.actions()[3] is window.backup_action


def test_file_menu_actions_have_icons(qtbot, service, board):
    window = _window(qtbot, service, board)

    for action in (
        window.import_action,
        window.export_action,
        window.backup_action,
    ):
        assert not action.icon().isNull()


@pytest.fixture
def calls(monkeypatch) -> list:
    """Record the transfers asked by the file menu."""
    recorded = []

    def recorder(name):
        def fake(parent, service):
            recorded.append((name, service))

        return fake

    for name in ("import_credentials", "export_credentials", "backup_vault"):
        monkeypatch.setattr(transfer, name, recorder(name))
    return recorded


def test_file_menu_actions_use_the_session_service(
    qtbot, service, board, calls
):
    window = _window(qtbot, service, board)

    window.import_action.trigger()
    window.export_action.trigger()
    window.backup_action.trigger()

    assert calls == [
        ("import_credentials", service),
        ("export_credentials", service),
        ("backup_vault", service),
    ]


def test_file_menu_actions_do_nothing_while_locked(
    qtbot, service, board, calls
):
    session = Session(service)
    window = MainWindow(session, SecretClipboard(clipboard=board))
    qtbot.addWidget(window)
    session.lock()

    window.import_action.trigger()
    window.export_action.trigger()
    window.backup_action.trigger()

    assert calls == []


@pytest.mark.parametrize(
    ("language", "title", "items", "warning"),
    [
        (
            "pt_BR",
            "Arquivo",
            [
                "Importar credenciais…",
                "Exportar credenciais…",
                "",
                "Fazer backup do cofre…",
                "",
                "Mover o cofre para o serviço web…",
                "",
                "Lixeira…",
                "",
                "Preferências…",
            ],
            EXPORT_WARNING_PT,
        ),
        (
            "es",
            "Archivo",
            [
                "Importar credenciales…",
                "Exportar credenciales…",
                "",
                "Hacer copia de seguridad de la bóveda…",
                "",
                "Mover la bóveda al servicio web…",
                "",
                "Papelera…",
                "",
                "Preferencias…",
            ],
            EXPORT_WARNING_ES,
        ),
    ],
)
def test_file_menu_and_export_warning_are_translated(
    qtbot,
    service,
    board,
    dialogs,
    parent,
    install,
    language,
    title,
    items,
    warning,
):
    install(language)
    window = _window(qtbot, service, board)
    dialogs.confirm_answer = QMessageBox.StandardButton.No

    assert window.menuBar().actions()[0].text() == title
    assert _menu_texts(_file_menu(window)) == items
    transfer.export_credentials(parent, service)
    assert dialogs.warnings == [warning]


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("pt_BR", "1 linhas não foram importadas."),
        ("es", "1 filas no se importaron."),
    ],
)
def test_skipped_rows_summary_is_translated(install, language, text):
    install(language)
    report = ImportReport(skipped=[Skipped(3, SKIPPED_NO_USERNAME)])

    assert text in transfer.import_summary(report, None)


def test_import_summary_is_translated_to_portuguese(
    dialogs, parent, service, tmp_path, install
):
    install("pt_BR")
    source = _write(
        tmp_path / "list.csv", b"Name,User name,Password\nMail,alice,pw\n"
    )
    dialogs.open_answer = (str(source), "CSV, Excel (*.csv *.xlsx)")

    transfer.import_credentials(parent, service)

    assert dialogs.informations[0].startswith(
        "1 credenciais importadas, 1 categorias criadas."
    )
    assert "Importadas" in [item.name for item in service.categories()]


def test_restore_dialog_texts_are_translated_to_portuguese(
    dialogs, parent, service, tmp_path, install
):
    install("pt_BR")
    backup_path = _backup(dialogs, parent, service, tmp_path)
    _restore_answers(dialogs, backup_path, tmp_path / "existing.msp")
    (tmp_path / "existing.msp").write_bytes(b"")

    transfer.restore_backup(parent, tmp_path)

    assert dialogs.warnings == [
        "Escolha um nome de arquivo que ainda não exista. Um cofre "
        "existente nunca é sobrescrito."
    ]


# Restore from the unlock screen


def test_restore_action_restores_and_points_the_dialog_at_the_new_vault(
    qtbot, dialogs, parent, service, kdf, tmp_path
):
    existing = tmp_path / "existing.msp"
    _create_vault(existing, kdf)
    backup_path = _backup(dialogs, parent, service, tmp_path)
    target = tmp_path / "restored.msp"
    _restore_answers(dialogs, backup_path, target)
    dialog = UnlockDialog(existing, kdf)
    qtbot.addWidget(dialog)

    dialog.restore_action.trigger()

    assert dialogs.folders == [str(tmp_path)]
    assert dialog.path == target
    assert dialog.file_label.text() == str(target)
    assert dialog.submit.text() == "Unlock"
    assert _contents(target)[0] == ["Work"]


IMPORT_SUFFIXES = (
    ".csv",
    ".tsv",
    ".txt",
    ".xlsx",
    ".xml",
    ".npw",
    ".html",
    ".htm",
    ".1pux",
)
KEEPASS2_FILE = (
    b'<?xml version="1.0" encoding="utf-8"?>\n'
    b"<KeePassFile><Root><Group><Name>Database</Name>"
    b"<Entry><String><Key>Title</Key><Value>Mail</Value></String>"
    b"<String><Key>UserName</Key><Value>alice</Value></String>"
    b"<String><Key>Password</Key><Value>pw1</Value></String>"
    b"</Entry></Group></Root></KeePassFile>"
)


def test_import_file_filter_lists_the_new_suffixes(
    monkeypatch, parent, service
):
    filters = []

    def ask(parent_widget, caption, folder="", file_filter="", *a, **k):
        filters.append(file_filter)
        return "", ""

    monkeypatch.setattr(QFileDialog, "getOpenFileName", ask)

    assert transfer.import_credentials(parent, service) is None
    (file_filter,) = filters
    for suffix in IMPORT_SUFFIXES:
        assert f"*{suffix}" in file_filter


def test_mapping_window_starts_with_the_columns_of_keepass2(
    dialogs, parent, service, tmp_path
):
    source = _write(tmp_path / "keepass.xml", KEEPASS2_FILE)
    dialogs.open_answer = (str(source), "KeePass (*.xml)")

    transfer.import_credentials(parent, service)

    (dialog,) = dialogs.mapping_dialogs
    assert dialog.mapping() == {
        "category": 0,
        "subcategory": 1,
        "name": 2,
        "description": 3,
        "url": 4,
        "username": 5,
        "password": 6,
    }
