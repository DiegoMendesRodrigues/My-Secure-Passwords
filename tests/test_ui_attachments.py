"""Tests of the attachments in the credential dialog, viewer and window.

No real modal dialog is shown: the message boxes, the file dialog, the
desktop services and the viewer's ``exec`` are replaced. The temporary
copies go to ``tmp_path``, never to the real temporary folder.
"""

import random
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtCore import QBuffer, QIODevice, QSettings, QUrl
from PySide6.QtGui import QColor, QImage
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QHeaderView,
    QMessageBox,
)

from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_format import (
    MAX_ATTACHMENT_BYTES,
    KdfParams,
)
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Attachment, Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import app_controller
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.views import credential_dialog, main_window
from my_secure_passwords.ui.views.attachment_viewer import (
    MAX_TEXT_BYTES,
    AttachmentViewer,
    can_preview,
    is_image,
    preview_text,
)
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.utils import temp_files
from my_secure_passwords.utils.clipboard import SecretClipboard
from test_ui_i18n import I18N, read_ts

PASSWORD = "correct horse battery"
CATEGORY_ID = uuid.uuid4()
LIMIT_TEXT = "The file is larger than 3 MB."


def _png() -> bytes:
    """Return a small valid PNG image."""
    image = QImage(8, 8, QImage.Format.Format_RGB32)
    image.fill(QColor("red"))
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def _attachment(name: str, data: bytes = b"data") -> Attachment:
    return Attachment(uuid.uuid4(), uuid.uuid4(), name, data)


def _credential() -> Credential:
    return Credential(uuid.uuid4(), CATEGORY_ID, "Mail", ICON_NAMES[0])


def _dialog(qtbot, attachments=None) -> CredentialDialog:
    """Return the form of a new credential with the given attachments."""
    dialog = CredentialDialog(
        _credential(),
        [(CATEGORY_ID, "Bank")],
        None,
        attachments=attachments,
    )
    qtbot.addWidget(dialog)
    return dialog


def _select(dialog: CredentialDialog, row: int) -> None:
    dialog.attachment_list.setCurrentItem(
        dialog.attachment_list.topLevelItem(row)
    )


@pytest.fixture
def messages(monkeypatch) -> dict:
    """Record the message boxes; questions get the answer in the dict."""
    recorded = {
        "warning": [],
        "question": [],
        "answer": QMessageBox.StandardButton.Yes,
    }

    class RecordingBox:
        StandardButton = QMessageBox.StandardButton

        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def question(parent, title, text, *args, **kwargs):
            recorded["question"].append(text)
            return recorded["answer"]

    monkeypatch.setattr(credential_dialog, "QMessageBox", RecordingBox)
    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def viewed(monkeypatch) -> list[str]:
    """Record the kind of each viewer that is shown, instead of showing it."""
    kinds: list[str] = []

    def fake_exec(self, *args, **kwargs) -> int:
        kinds.append(self.kind)
        return 0

    monkeypatch.setattr(AttachmentViewer, "exec", fake_exec)
    return kinds


@pytest.fixture
def opened(monkeypatch) -> list[str]:
    """Record the local files handed to the desktop, instead of opening."""
    paths: list[str] = []

    class RecordingDesktop:
        @staticmethod
        def openUrl(url: QUrl, *args, **kwargs) -> bool:
            paths.append(url.toLocalFile())
            return True

    monkeypatch.setattr(
        credential_dialog, "QDesktopServices", RecordingDesktop
    )
    return paths


# Viewer


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"plain text", "plain text"),
        ("accentuação".encode(), "accentuação"),
        (b"with\0nul", None),
        (b"\xff\xfe not utf-8", None),
        (b"x" * (MAX_TEXT_BYTES + 1), None),
    ],
)
def test_preview_text_shows_only_short_text(data, expected):
    assert preview_text(data) == expected


def test_preview_text_accepts_exactly_one_mib():
    assert preview_text(b"a" * MAX_TEXT_BYTES) == "a" * MAX_TEXT_BYTES


@pytest.mark.parametrize(
    "name, data, kind",
    [
        ("photo.png", "png", "image"),
        ("notes.txt", b"hello", "text"),
        ("blob.bin", b"\x00\x01\x02", "none"),
    ],
)
def test_viewer_chooses_the_kind_of_preview(qtbot, name, data, kind):
    content = _png() if data == "png" else data
    viewer = AttachmentViewer(name, content)
    qtbot.addWidget(viewer)
    assert viewer.kind == kind
    assert viewer.windowTitle() == name


# Dialog: the list and its buttons


def test_stored_attachments_are_listed_with_their_sizes(qtbot):
    dialog = _dialog(
        qtbot,
        [_attachment("a.txt", b"x" * 2048), _attachment("b.pdf", b"12345")],
    )
    tree = dialog.attachment_list
    assert tree.topLevelItemCount() == 2
    assert tree.topLevelItem(0).text(0) == "a.txt"
    assert tree.topLevelItem(0).text(1) == "2 KB"
    assert tree.topLevelItem(1).text(0) == "b.pdf"
    assert tree.topLevelItem(1).text(1) == "5 B"


def test_view_open_and_remove_need_a_selected_file(qtbot):
    dialog = _dialog(qtbot, [_attachment("a.txt")])
    for button in (
        dialog.view_attachment_button,
        dialog.open_attachment_button,
        dialog.remove_attachment_button,
    ):
        assert not button.isEnabled()
    _select(dialog, 0)
    for button in (
        dialog.view_attachment_button,
        dialog.open_attachment_button,
        dialog.remove_attachment_button,
    ):
        assert button.isEnabled()


def test_add_is_disabled_at_the_limit(qtbot):
    two = [_attachment("a.txt"), _attachment("b.txt")]
    assert _dialog(qtbot, two).add_attachment_button.isEnabled()
    three = two + [_attachment("c.txt")]
    assert not _dialog(qtbot, three).add_attachment_button.isEnabled()


def test_add_does_not_open_the_file_dialog_at_the_limit(qtbot, monkeypatch):
    calls = []
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda *args, **kwargs: calls.append(1) or ("", ""),
    )
    dialog = _dialog(qtbot, [_attachment(f"{n}.txt") for n in "abc"])
    dialog.add_attachment()
    assert calls == []


def test_add_attaches_the_chosen_file(qtbot, monkeypatch, tmp_path: Path):
    path = tmp_path / "new.txt"
    path.write_bytes(b"data")
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda *args, **kwargs: (str(path), ""),
    )
    dialog = _dialog(qtbot)
    dialog.add_attachment()
    assert dialog.attachment_list.topLevelItemCount() == 1
    assert dialog.attachment_changes() == ([("new.txt", b"data")], [])


# Dialog: attaching files


def test_attach_path_adds_a_file(qtbot, tmp_path: Path):
    path = tmp_path / "new.txt"
    path.write_bytes(b"data")
    dialog = _dialog(qtbot)
    assert dialog.attach_path(path)
    assert dialog.attachment_changes() == ([("new.txt", b"data")], [])


def test_attach_path_accepts_exactly_three_mib(qtbot, tmp_path: Path):
    path = tmp_path / "big.bin"
    path.write_bytes(bytes(MAX_ATTACHMENT_BYTES))
    assert _dialog(qtbot).attach_path(path)


def test_attach_path_refuses_a_file_over_three_mib(
    qtbot, tmp_path: Path, messages
):
    path = tmp_path / "huge.bin"
    path.write_bytes(bytes(MAX_ATTACHMENT_BYTES + 1))
    dialog = _dialog(qtbot)
    assert not dialog.attach_path(path)
    assert messages["warning"] == [LIMIT_TEXT]
    assert dialog.attachment_changes() == ([], [])


def test_attach_path_refuses_an_empty_file(qtbot, tmp_path: Path, messages):
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    dialog = _dialog(qtbot)
    assert not dialog.attach_path(path)
    assert messages["warning"] == ["The file is empty."]
    assert dialog.attachment_changes() == ([], [])


def test_attach_path_refuses_a_file_that_cannot_be_read(
    qtbot, tmp_path: Path, messages
):
    dialog = _dialog(qtbot)
    assert not dialog.attach_path(tmp_path / "missing.txt")
    assert messages["warning"] == ["The file could not be read."]
    assert dialog.attachment_list.topLevelItemCount() == 0


# Dialog: changes to the files


def test_removing_a_stored_file_marks_it_as_removed(qtbot, messages):
    messages["answer"] = QMessageBox.StandardButton.Yes
    stored = _attachment("a.txt")
    dialog = _dialog(qtbot, [stored, _attachment("b.txt")])
    _select(dialog, 0)
    dialog.remove_attachment()
    assert dialog.attachment_list.topLevelItemCount() == 1
    assert dialog.attachment_changes() == ([], [stored])


def test_removing_a_new_file_discards_it(qtbot, tmp_path: Path, messages):
    messages["answer"] = QMessageBox.StandardButton.Yes
    path = tmp_path / "new.txt"
    path.write_bytes(b"data")
    dialog = _dialog(qtbot)
    dialog.attach_path(path)
    _select(dialog, 0)
    dialog.remove_attachment()
    assert dialog.attachment_changes() == ([], [])


def test_removing_asks_first_and_no_keeps_a_stored_file(qtbot, messages):
    messages["answer"] = QMessageBox.StandardButton.No
    stored = _attachment("a.txt")
    dialog = _dialog(qtbot, [stored])
    _select(dialog, 0)
    dialog.remove_attachment()
    assert len(messages["question"]) == 1
    assert dialog._removed == []
    assert dialog._added == []
    assert dialog.attachment_list.topLevelItemCount() == 1
    assert dialog.attachment_changes() == ([], [])


def test_removing_asks_first_and_no_keeps_a_new_file(
    qtbot, tmp_path: Path, messages
):
    messages["answer"] = QMessageBox.StandardButton.No
    path = tmp_path / "new.txt"
    path.write_bytes(b"data")
    dialog = _dialog(qtbot)
    dialog.attach_path(path)
    _select(dialog, 0)
    dialog.remove_attachment()
    assert len(messages["question"]) == 1
    assert len(dialog._added) == 1
    assert dialog.attachment_list.topLevelItemCount() == 1


def test_removing_question_names_the_file(qtbot, messages):
    dialog = _dialog(qtbot, [_attachment("contract.pdf")])
    _select(dialog, 0)
    dialog.remove_attachment()
    [text] = messages["question"]
    assert text == 'Remove "contract.pdf" from the credential?'


@pytest.mark.parametrize("language", ["pt_BR", "pt_PT", "es", "fr", "de"])
def test_removing_question_is_translated_with_the_name(
    qtbot, messages, qapp, language
):
    translators = install_translators(qapp, language)
    try:
        dialog = _dialog(qtbot, [_attachment("contrato.pdf")])
        _select(dialog, 0)
        dialog.remove_attachment()
    finally:
        for translator in translators:
            qapp.removeTranslator(translator)
    [text] = messages["question"]
    assert "contrato.pdf" in text
    assert text != 'Remove "contrato.pdf" from the credential?'
    source = 'Remove "{0}" from the credential?'
    catalog = {
        entry.source: entry
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.context == "CredentialDialog"
    }
    assert source in catalog, f"{source!r} is missing from {language}"
    assert catalog[source].kind != "unfinished"
    assert catalog[source].translation.strip()


def test_removing_a_file_when_nothing_is_selected_changes_nothing(qtbot):
    stored = _attachment("a.txt")
    dialog = _dialog(qtbot, [stored])
    dialog.remove_attachment()
    assert dialog.attachment_list.topLevelItemCount() == 1
    assert dialog.attachment_changes() == ([], [])


# Dialog: viewing and opening


@pytest.mark.parametrize(
    "name, data, kind",
    [("photo.png", "png", "image"), ("notes.txt", b"hi", "text")],
)
def test_view_shows_the_selected_file_in_the_viewer(
    qtbot, viewed, name, data, kind
):
    content = _png() if data == "png" else data
    dialog = _dialog(qtbot, [_attachment(name, content)])
    _select(dialog, 0)
    dialog.view_attachment()
    assert viewed == [kind]


def test_double_click_views_the_file(qtbot, viewed):
    dialog = _dialog(qtbot, [_attachment("notes.txt", b"hi")])
    # A double click selects the row before the signal is emitted.
    _select(dialog, 0)
    dialog.attachment_list.itemDoubleClicked.emit(
        dialog.attachment_list.topLevelItem(0), 0
    )
    assert viewed == ["text"]


def test_open_refuses_a_program_and_asks_nothing(qtbot, messages, opened):
    dialog = _dialog(qtbot, [_attachment("setup.exe", b"MZ")])
    _select(dialog, 0)
    dialog.open_attachment()
    assert messages["warning"] == [
        "Programs and scripts are not opened from here. Use View, or save "
        "the file and open it yourself."
    ]
    assert messages["question"] == []
    assert opened == []


def test_open_does_nothing_when_the_question_is_refused(
    qtbot, messages, opened, monkeypatch
):
    written = []
    monkeypatch.setattr(
        temp_files,
        "write_copy",
        lambda name, data: written.append(name),
    )
    messages["answer"] = QMessageBox.StandardButton.No
    dialog = _dialog(qtbot, [_attachment("report.pdf", b"%PDF")])
    _select(dialog, 0)
    dialog.open_attachment()
    assert len(messages["question"]) == 1
    assert written == []
    assert opened == []


def test_open_hands_a_temporary_copy_to_the_desktop(
    qtbot, messages, opened, monkeypatch, tmp_path: Path
):
    copies = []

    def fake_write_copy(name: str, data: bytes) -> Path:
        path = tmp_path / "copy" / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        copies.append((name, data))
        return path

    monkeypatch.setattr(temp_files, "write_copy", fake_write_copy)
    dialog = _dialog(qtbot, [_attachment("report.pdf", b"%PDF")])
    _select(dialog, 0)
    dialog.open_attachment()
    assert copies == [("report.pdf", b"%PDF")]
    assert [Path(item) for item in opened] == [
        tmp_path / "copy" / "report.pdf"
    ]


# Main window: saving the attachment changes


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
def repository(tmp_path: Path) -> Iterator[SqliteRepository]:
    storage = SqliteRepository.create(tmp_path / "vault.msp")
    yield storage
    storage.close()


@pytest.fixture
def service(repository, kdf: KdfParams) -> VaultService:
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def make_window(qtbot, service):
    """Return a factory of shown windows over the same vault."""
    created = []

    def build() -> MainWindow:
        window = MainWindow(
            Session(service), SecretClipboard(clipboard=_FakeBoard())
        )
        qtbot.addWidget(window)
        window.show()
        qtbot.waitExposed(window)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


def _dialog_change(monkeypatch, change) -> None:
    """Run ``change`` on the credential dialog and accept it."""

    def fake_exec(self, *args, **kwargs):
        change(self)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(CredentialDialog, "exec", fake_exec)


def _window_with_mail(service: VaultService, make_window):
    """Return a window with the credential "Mail" selected in "Bank"."""
    category = service.add_category("Bank", ICON_NAMES[0])
    mail = service.add_credential(
        category.id, "Mail", ICON_NAMES[0], username="ana", password="pw"
    )
    window = make_window()
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )
    return window, mail


def _names(service: VaultService, credential_id: uuid.UUID) -> list[str]:
    return [item.name for item in service.attachments(credential_id)]


def test_edit_applies_removed_and_added_files(
    service, make_window, monkeypatch, messages, tmp_path: Path
):
    window, mail = _window_with_mail(service, make_window)
    service.add_attachment(mail.id, "old.txt", b"old")
    new_file = tmp_path / "new.txt"
    new_file.write_bytes(b"new")

    def change(dialog):
        _select(dialog, 0)
        dialog.remove_attachment()
        dialog.attach_path(new_file)

    _dialog_change(monkeypatch, change)
    window.edit_credential()
    assert _names(service, mail.id) == ["new.txt"]


def test_new_credential_is_saved_with_its_file(
    service, make_window, monkeypatch, messages, tmp_path: Path
):
    category = service.add_category("Bank", ICON_NAMES[0])
    window = make_window()
    window.category_tree.setCurrentItem(window.category_tree.topLevelItem(0))
    receipt = tmp_path / "receipt.txt"
    receipt.write_bytes(b"paid")

    def change(dialog):
        dialog.name.setText("Netflix")
        dialog.attach_path(receipt)

    _dialog_change(monkeypatch, change)
    window.new_credential()
    saved = service.credentials(category.id)
    assert [item.name for item in saved] == ["Netflix"]
    assert _names(service, saved[0].id) == ["receipt.txt"]


def test_a_fourth_file_is_reported_and_the_window_stays_usable(
    service, make_window, monkeypatch, messages, tmp_path: Path
):
    window, mail = _window_with_mail(service, make_window)
    for index in range(3):
        service.add_attachment(mail.id, f"file-{index}.txt", b"x")
    extra = tmp_path / "extra.txt"
    extra.write_bytes(b"x")

    _dialog_change(monkeypatch, lambda dialog: dialog.attach_path(extra))
    window.edit_credential()
    assert len(messages["warning"]) == 1
    assert len(service.attachments(mail.id)) == 3
    assert window.credential_list.topLevelItemCount() == 1


# Locking removes the temporary copies


@pytest.fixture
def lock_controller(qapp, tmp_path: Path, kdf, monkeypatch):
    """Yield a controller whose vault is in a temporary folder."""
    vault_file = tmp_path / "Documents" / "vault.msp"
    vault_file.parent.mkdir(parents=True)
    repository = SqliteRepository.create(vault_file)
    VaultService.create(repository, PASSWORD, kdf)
    repository.close()
    monkeypatch.setattr(
        app_controller, "default_vault_path", lambda: vault_file
    )
    monkeypatch.setattr(QApplication, "quit", lambda *args, **kwargs: None)
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    instance = AppController(qapp, settings, kdf)
    yield instance
    instance._release()
    if instance.window is not None:
        instance.window.close()
        instance.window = None
    if instance.unlock_dialog is not None:
        instance.unlock_dialog.close()
    qapp.removeEventFilter(instance)


@pytest.fixture
def temp_root(tmp_path: Path, monkeypatch) -> Path:
    """Send the temporary copies into ``tmp_path`` and forget older ones."""
    counter = iter(range(1, 10_000))

    def fake_mkdtemp(prefix: str = "", **kwargs) -> str:
        folder = tmp_path / "temp" / f"{prefix}{next(counter)}"
        folder.mkdir(parents=True)
        return str(folder)

    monkeypatch.setattr(temp_files.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(temp_files, "_folders", [])
    return tmp_path / "temp"


def test_locking_the_vault_removes_the_decrypted_copies(
    lock_controller, qtbot, temp_root: Path, monkeypatch
):
    lock_controller.start()
    dialog = lock_controller.unlock_dialog
    dialog.password.setText(PASSWORD)
    dialog.submit.click()
    qtbot.waitUntil(lambda: lock_controller.window is not None, timeout=5000)
    copy = temp_files.write_copy("report.pdf", b"%PDF")
    assert copy.exists()
    lock_controller.session.lock()
    qtbot.waitUntil(lambda: lock_controller.window is None, timeout=5000)
    assert not copy.exists()
    assert temp_files._folders == []


# Viewer: what can be shown


def test_can_preview_accepts_a_picture_and_text(qtbot):
    assert can_preview(_png())
    assert is_image(_png())
    assert can_preview(b"notes")
    assert not is_image(b"notes")


@pytest.mark.parametrize(
    "data",
    [
        random.Random(1234).randbytes(512),
        bytes(range(128, 256)),
        b"\x00\x01\x02",
    ],
)
def test_can_preview_refuses_binary_data(data):
    assert not can_preview(data)
    assert not is_image(data)


def test_empty_data_is_no_picture_but_an_empty_text():
    # An empty file is never attached, but a stored one still opens as text.
    assert not is_image(b"")
    assert preview_text(b"") == ""
    assert can_preview(b"")


# Dialog: only files that can be shown are viewed


@pytest.mark.parametrize(
    "name, data",
    [
        ("blob.bin", b"\x00\x01\x02"),
        ("latin.txt", "acentuação".encode("latin-1")),
        ("big.txt", b"a" * (MAX_TEXT_BYTES + 1)),
    ],
)
def test_view_is_disabled_for_a_file_that_cannot_be_shown(qtbot, name, data):
    dialog = _dialog(qtbot, [_attachment(name, data)])
    _select(dialog, 0)
    assert dialog.open_attachment_button.isEnabled()
    assert not dialog.view_attachment_button.isEnabled()


@pytest.mark.parametrize(
    "name, data",
    [
        ("photo.png", "png"),
        ("notes.txt", b"hi"),
        ("exact.txt", b"a" * MAX_TEXT_BYTES),
    ],
)
def test_view_is_enabled_for_a_file_that_can_be_shown(qtbot, name, data):
    content = _png() if data == "png" else data
    dialog = _dialog(qtbot, [_attachment(name, content)])
    _select(dialog, 0)
    assert dialog.view_attachment_button.isEnabled()


def test_view_is_disabled_without_a_selection(qtbot):
    dialog = _dialog(qtbot, [_attachment("notes.txt", b"hi")])
    assert not dialog.view_attachment_button.isEnabled()


def test_view_follows_the_selected_file(qtbot):
    dialog = _dialog(
        qtbot,
        [
            _attachment("blob.bin", b"\x00\x01"),
            _attachment("notes.txt", b"hi"),
        ],
    )
    _select(dialog, 0)
    assert not dialog.view_attachment_button.isEnabled()
    _select(dialog, 1)
    assert dialog.view_attachment_button.isEnabled()
    _select(dialog, 0)
    assert not dialog.view_attachment_button.isEnabled()


def test_double_click_does_not_view_a_file_that_cannot_be_shown(qtbot, viewed):
    dialog = _dialog(qtbot, [_attachment("blob.bin", b"\x00\x01\x02")])
    _select(dialog, 0)
    dialog.attachment_list.itemDoubleClicked.emit(
        dialog.attachment_list.topLevelItem(0), 0
    )
    assert viewed == []


# Dialog: the width of the list


def test_file_name_column_stretches_and_size_column_fits(qtbot):
    dialog = _dialog(qtbot, [_attachment("a-long-file-name.txt", b"x")])
    assert dialog.minimumWidth() == 820
    header = dialog.attachment_list.header()
    assert header.sectionResizeMode(0) == QHeaderView.ResizeMode.Stretch
    assert (
        header.sectionResizeMode(1) == QHeaderView.ResizeMode.ResizeToContents
    )


def test_file_name_column_is_wider_than_the_size_column(qtbot):
    dialog = _dialog(qtbot, [_attachment("a.txt", b"x" * 2048)])
    dialog.show()
    qtbot.waitExposed(dialog)
    tree = dialog.attachment_list
    assert tree.columnWidth(0) > tree.columnWidth(1)


# Translations of the new texts


NEW_TEXTS = (
    "Attachments",
    "Add…",
    "Attach a file",
    "Remove",
    "View",
    "Open",
    "Size",
    "This file cannot be shown here.",
    "The file is larger than 3 MB.",
    "The file is empty.",
    "The file could not be read.",
    "Programs and scripts are not opened from here. Use View, or save the "
    "file and open it yourself.",
)


@pytest.mark.parametrize("language", ["pt_BR", "pt_PT", "es", "fr", "de"])
def test_attachment_texts_are_translated(language):
    entries = {
        entry.source: entry for entry in read_ts(I18N / f"{language}.ts")
    }
    for text in NEW_TEXTS:
        assert text in entries, text
        entry = entries[text]
        assert entry.kind != "unfinished", text
        assert entry.translation.strip(), text
