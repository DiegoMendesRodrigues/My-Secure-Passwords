"""Tests of the web service: dialogs, connection and moves of a vault.

The service is the real PHP one from the ``php_service`` fixture (SQLite on
a local port), so the tests skip when PHP is missing. Every dialog and
message box is replaced, so none opens for real; the access tokens are kept
in memory, never in the system credential vault, and the files are written
only inside ``tmp_path``.
"""

import socket
from datetime import date
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QGuiApplication, QTextDocument
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QWidget,
)

from my_secure_passwords.core import kdf_watch
from my_secure_passwords.core.credential_store import MemoryCredentialStore
from my_secure_passwords.core.errors import (
    IntegrityError,
    SecretStoreError,
    VaultError,
)
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import (
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
    VaultService,
)
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import resources_rc  # noqa: F401
from my_secure_passwords.ui.app_controller import AppController
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.views import web_service
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.remote_dialog import (
    ConnectDialog,
    TokenDialog,
)
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog
from my_secure_passwords.ui.views.web_service import MoveResult
from my_secure_passwords.utils.clipboard import SecretClipboard

PASSWORD = "correct horse battery"
VAULT_TYPE = "My Secure Passwords (*.msp)"
NOT_OVERWRITTEN = (
    "Choose a file name that does not exist yet. An existing vault is "
    "never overwritten."
)
WRONG_PASSWORD = "Wrong password, or the vault file was modified."
REFUSED = "The web service refused the access token or the invite code."
ADDRESS_ERROR = "The address must start with https://"
REMOTE_KEY_PREFIX = "remote_kdf/"
LOCAL_SUFFIX = "(local copy"


class _Messages:
    """Record the message boxes; ``answer`` is the question's button."""

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.informations: list[str] = []
        self.questions: list[str] = []
        self.answer = QMessageBox.StandardButton.Yes

    def warning(self, parent, title, text, *args, **kwargs):
        self.warnings.append(text)
        return QMessageBox.StandardButton.Ok

    def information(self, parent, title, text, *args, **kwargs):
        self.informations.append(text)
        return QMessageBox.StandardButton.Ok

    def question(self, parent, title, text, *args, **kwargs):
        self.questions.append(text)
        return self.answer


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
def messages(monkeypatch) -> _Messages:
    """Replace every message box, so none opens for real."""
    box = _Messages()
    monkeypatch.setattr(QMessageBox, "warning", box.warning)
    monkeypatch.setattr(QMessageBox, "information", box.information)
    monkeypatch.setattr(QMessageBox, "question", box.question)
    return box


@pytest.fixture(autouse=True)
def no_file_dialog(monkeypatch) -> None:
    """Fail loudly if a test opens a real file dialog."""

    def refuse(*args, **kwargs):
        raise AssertionError("a real file dialog was opened")

    monkeypatch.setattr(QFileDialog, "getOpenFileName", refuse)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", refuse)


@pytest.fixture(autouse=True)
def shown_tokens(monkeypatch) -> list[str]:
    """Record the tokens shown in the token dialog, which is not run."""
    shown: list[str] = []

    def fake_exec(dialog):
        shown.append(dialog.token_edit.text())
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(TokenDialog, "exec", fake_exec)
    return shown


@pytest.fixture
def store() -> MemoryCredentialStore:
    return MemoryCredentialStore()


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture
def parent(qtbot) -> QWidget:
    widget = QWidget()
    qtbot.addWidget(widget)
    return widget


@pytest.fixture
def board() -> _FakeBoard:
    return _FakeBoard()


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
def local_vault(tmp_path: Path, kdf: KdfParams):
    """Yield an unlocked local vault with one category and two credentials."""
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    vault = VaultService.create(repository, PASSWORD, kdf)
    _fill(vault)
    yield repository, vault
    repository.close()


@pytest.fixture
def clipboard_text():
    """Yield the system clipboard of the offscreen platform, then clear it."""
    clipboard = QGuiApplication.clipboard()
    clipboard.clear()
    yield clipboard
    clipboard.clear()


@pytest.fixture
def controller(qapp, settings, kdf, store, monkeypatch):
    """Yield a controller that is released after the test."""
    monkeypatch.setattr(QApplication, "quit", lambda *args: None)
    instance = AppController(qapp, settings, kdf, secrets=store)
    yield instance
    instance._release()
    if instance.window is not None:
        instance.window.close()
        instance.window = None
    if instance.unlock_dialog is not None:
        instance.unlock_dialog.close()
    qapp.removeEventFilter(instance)


# Helpers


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


def _data(vault: VaultService) -> list[tuple[str, ...]]:
    """Return every category and credential of an unlocked vault, sorted."""
    rows: list[tuple[str, ...]] = []
    for category in vault.categories():
        rows.append(("category", category.name, category.icon))
        for item in vault.credentials(category.id):
            rows.append(
                (
                    "credential",
                    category.name,
                    item.name,
                    item.username,
                    item.password,
                    item.icon,
                )
            )
    return sorted(rows)


def _new_remote_vault(service, kdf: KdfParams, fill: bool = True) -> str:
    """Create a vault on the service and return its access token."""
    token = new_token()
    repository = RemoteRepository.create(service.url, service.invite(), token)
    try:
        vault = VaultService.create(repository, PASSWORD, kdf)
        if fill:
            _fill(vault)
    finally:
        repository.close()
    return token


def _unlock_remote(
    url: str, token: str
) -> tuple[RemoteRepository, VaultService]:
    repository = RemoteRepository(url, token)
    return repository, VaultService.unlock(repository, PASSWORD)


def _answer_connect(monkeypatch, url: str, **fields):
    """Make the connection dialog answer with the given fields.

    Returns the list of dialogs that were run.
    """
    accepted = fields.pop("accepted", True)
    asked: list[ConnectDialog] = []

    def fake_exec(dialog):
        asked.append(dialog)
        dialog.url_edit.setText(url)
        dialog.token_edit.setText(fields.get("token", ""))
        dialog.invite_edit.setText(fields.get("invite", ""))
        dialog.create_box.setChecked(fields.get("create", False))
        if accepted:
            return QDialog.DialogCode.Accepted
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(ConnectDialog, "exec", fake_exec)
    return asked


def _answer_save(monkeypatch, name: str) -> None:
    """Make the save dialog answer ``name``; an empty name is a cancel."""
    answer = (name, VAULT_TYPE if name else "")
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *args, **kwargs: answer
    )


def _collect(dialog: UnlockDialog) -> list:
    """Record what the dialog unlocks, as (repository, service) pairs."""
    unlocked: list = []
    dialog.unlocked.connect(
        lambda repository, service: unlocked.append((repository, service))
    )
    return unlocked


def _type(dialog: UnlockDialog, password: str) -> None:
    dialog.password.setText(password)
    if dialog.creating:
        dialog.repeat.setText(password)


def _window(qtbot, service, board, store) -> MainWindow:
    window = MainWindow(
        Session(service),
        SecretClipboard(clipboard=board),
        secrets=store,
    )
    qtbot.addWidget(window)
    return window


def _file_menu_texts(window: MainWindow) -> list[str]:
    menu = window.menuBar().actions()[0].menu()
    return [action.text() for action in menu.actions()]


def _free_address() -> str:
    """Return the address of a local port where nothing listens."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}"


# Connection dialog


def test_connect_button_is_disabled_without_fields(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    assert not dialog.ok_button.isEnabled()


def test_connect_needs_an_address_and_a_token(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)

    dialog.url_edit.setText("https://vault.example")
    assert not dialog.ok_button.isEnabled()

    dialog.token_edit.setText("token")
    assert dialog.ok_button.isEnabled()

    dialog.url_edit.clear()
    assert not dialog.ok_button.isEnabled()


def test_create_mode_swaps_the_token_for_an_invite_code(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    assert not dialog.token_edit.isHidden()
    assert dialog.invite_edit.isHidden()

    dialog.create_box.setChecked(True)

    assert dialog.creating
    assert dialog.token_edit.isHidden()
    assert not dialog.invite_edit.isHidden()


def test_create_mode_needs_an_invite_not_a_token(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    dialog.create_box.setChecked(True)
    dialog.url_edit.setText("https://vault.example")
    dialog.token_edit.setText("token")
    assert not dialog.ok_button.isEnabled()

    dialog.invite_edit.setText("  invite-code  ")

    assert dialog.ok_button.isEnabled()
    assert dialog.invite() == "invite-code"


def test_getters_return_what_was_typed(qtbot):
    dialog = ConnectDialog(url="  https://vault.example/  ")
    qtbot.addWidget(dialog)
    dialog.token_edit.setText(" token ")
    dialog.invite_edit.setText(" invite ")

    assert dialog.url() == "https://vault.example/"
    assert dialog.token() == "token"
    assert dialog.invite() == "invite"
    assert not dialog.creating


def test_url_argument_fills_the_address(qtbot):
    dialog = ConnectDialog(url="https://vault.example")
    qtbot.addWidget(dialog)
    assert dialog.url_edit.text() == "https://vault.example"


def test_invalid_address_shows_an_error_and_is_not_accepted(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    dialog.url_edit.setText("http://vault.example")
    dialog.token_edit.setText("token")

    dialog.ok_button.click()

    assert dialog.error.text() == ADDRESS_ERROR
    assert dialog.result() == 0


def test_https_address_is_accepted(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    dialog.url_edit.setText("https://vault.example")
    dialog.token_edit.setText("token")

    dialog.ok_button.click()

    assert dialog.error.text() == ""
    assert dialog.result() == 1


def test_plain_http_to_this_computer_is_accepted(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    dialog.url_edit.setText("http://127.0.0.1:8080")
    dialog.token_edit.setText("token")

    dialog.ok_button.click()

    assert dialog.result() == 1


def test_create_only_hides_the_checkbox_and_checks_it(qtbot):
    dialog = ConnectDialog(create_only=True)
    qtbot.addWidget(dialog)
    assert dialog.create_box.isChecked()
    assert dialog.create_box.isHidden()
    assert dialog.creating


def test_connect_dialog_is_translated_to_portuguese(qtbot, install):
    install("pt_BR")
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)

    texts = {button.text() for button in dialog.findChildren(QPushButton)}
    assert dialog.windowTitle() == "Serviço web"
    assert dialog.create_box.text() == "Criar um novo cofre no serviço"
    assert {"Continuar", "Cancelar"} <= texts


def test_connect_dialog_is_translated_to_spanish(qtbot, install):
    install("es")
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)

    texts = {button.text() for button in dialog.findChildren(QPushButton)}
    assert dialog.windowTitle() == "Servicio web"
    assert dialog.create_box.text() == (
        "Crear una nueva bóveda en el servicio"
    )
    assert {"Continuar", "Cancelar"} <= texts


def test_invalid_address_error_is_translated(qtbot, install):
    install("pt_BR")
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)
    dialog.url_edit.setText("http://vault.example")
    dialog.token_edit.setText("token")

    dialog.ok_button.click()

    assert dialog.error.text() == "O endereço deve começar com https://"


# Token dialog


def test_token_dialog_shows_the_token_read_only(qtbot):
    dialog = TokenDialog("token-value-123")
    qtbot.addWidget(dialog)
    assert dialog.token_edit.text() == "token-value-123"
    assert dialog.token_edit.isReadOnly()


def test_copy_button_puts_the_token_on_the_clipboard(qtbot, clipboard_text):
    dialog = TokenDialog("token-value-123")
    qtbot.addWidget(dialog)

    dialog.copy_button.click()

    assert clipboard_text.text() == "token-value-123"


def test_token_dialog_is_translated_to_portuguese(qtbot, install):
    install("pt_BR")
    dialog = TokenDialog("token")
    qtbot.addWidget(dialog)
    texts = {button.text() for button in dialog.findChildren(QPushButton)}
    assert {"Copiar", "Já guardei"} <= texts


# Connecting to the service


def test_create_new_vault_saves_the_token_and_shows_it(
    php_service, monkeypatch, store, parent, shown_tokens
):
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )

    result = web_service.connect_to_service(parent, store)

    assert result == (php_service.url, True)
    token = store.get(php_service.url)
    assert token
    assert shown_tokens == [token]
    repository = RemoteRepository(php_service.url, token)
    try:
        with pytest.raises(VaultError):
            repository.get_header()
    finally:
        repository.close()


def test_token_of_an_empty_vault_connects(
    php_service, monkeypatch, store, parent
):
    token = new_token()
    RemoteRepository.create(
        php_service.url, php_service.invite(), token
    ).close()
    _answer_connect(monkeypatch, php_service.url, token=token)

    result = web_service.connect_to_service(parent, store)

    assert result == (php_service.url, True)
    assert store.get(php_service.url) == token


def test_token_of_a_vault_with_data_connects_as_not_empty(
    php_service, kdf, monkeypatch, store, parent
):
    token = _new_remote_vault(php_service, kdf)
    _answer_connect(monkeypatch, php_service.url, token=token)

    result = web_service.connect_to_service(parent, store)

    assert result == (php_service.url, False)
    assert store.get(php_service.url) == token


def test_wrong_token_warns_and_saves_nothing(
    php_service, kdf, monkeypatch, store, parent, messages
):
    _new_remote_vault(php_service, kdf)
    _answer_connect(monkeypatch, php_service.url, token="wrong-token")

    result = web_service.connect_to_service(parent, store)

    assert result is None
    assert messages.warnings == [REFUSED]
    assert store.get(php_service.url) is None


def test_used_invite_warns_and_keeps_the_first_token(
    php_service, monkeypatch, store, parent, messages
):
    invite = php_service.invite()
    _answer_connect(monkeypatch, php_service.url, invite=invite, create=True)
    assert web_service.connect_to_service(parent, store) is not None
    first = store.get(php_service.url)

    result = web_service.connect_to_service(parent, store)

    assert result is None
    assert messages.warnings == [REFUSED]
    assert store.get(php_service.url) == first


def test_unreachable_service_warns_and_returns_none(
    monkeypatch, store, parent, messages
):
    address = _free_address()
    _answer_connect(monkeypatch, address, token="token")

    result = web_service.connect_to_service(parent, store)

    assert result is None
    assert len(messages.warnings) == 1
    assert store.get(address) is None


def test_cancelled_connection_returns_none_silently(
    monkeypatch, store, parent, messages
):
    _answer_connect(monkeypatch, "https://vault.example", accepted=False)

    assert web_service.connect_to_service(parent, store) is None
    assert messages.warnings == []
    assert messages.informations == []


# Unlock screen on the web service


def test_create_remote_vault_with_password_and_repeat(
    php_service, kdf, settings, store, tmp_path, qtbot
):
    url = php_service.url
    token = new_token()
    RemoteRepository.create(url, php_service.invite(), token).close()
    store.set(url, token)
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)
    dialog.set_remote(url, empty=True)
    unlocked = _collect(dialog)
    assert dialog.creating
    assert dialog.submit.text() == "Create vault"

    _type(dialog, "short")
    assert not dialog.submit.isEnabled()

    _type(dialog, PASSWORD)
    assert dialog.submit.isEnabled()
    dialog.submit.click()

    assert len(unlocked) == 1
    repository, service = unlocked[0]
    try:
        assert isinstance(repository, RemoteRepository)
        assert _data(service) == []
    finally:
        repository.close()


def test_reopened_remote_vault_unlocks_with_the_same_password(
    php_service, kdf, settings, store, tmp_path, qtbot
):
    token = _new_remote_vault(php_service, kdf)
    store.set(php_service.url, token)
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)
    unlocked = _collect(dialog)
    assert not dialog.creating

    _type(dialog, PASSWORD)
    dialog.submit.click()

    assert len(unlocked) == 1
    repository, service = unlocked[0]
    try:
        assert isinstance(repository, RemoteRepository)
        assert len(_data(service)) == 3
    finally:
        repository.close()


def test_wrong_password_on_the_service_shows_an_error(
    php_service, kdf, settings, store, tmp_path, qtbot
):
    token = _new_remote_vault(php_service, kdf)
    store.set(php_service.url, token)
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)
    unlocked = _collect(dialog)

    _type(dialog, "not the password")
    dialog.submit.click()

    assert unlocked == []
    assert dialog.error.text() == WRONG_PASSWORD
    assert dialog.submit.isEnabled()


def test_missing_token_shows_an_error(
    php_service, kdf, settings, store, tmp_path, qtbot
):
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)
    unlocked = _collect(dialog)

    _type(dialog, PASSWORD)
    dialog.submit.click()

    assert unlocked == []
    assert dialog.error.text() == REFUSED


def _remote_dialog(php_service, kdf, settings, store, tmp_path, qtbot):
    """Return an unlock dialog for an existing vault, with data."""
    token = _new_remote_vault(php_service, kdf)
    store.set(php_service.url, token)
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)
    return dialog


def test_costlier_key_derivation_asks_and_refusing_unlocks_nothing(
    php_service, kdf, settings, store, tmp_path, qtbot, messages
):
    dialog = _remote_dialog(php_service, kdf, settings, store, tmp_path, qtbot)
    unlocked = _collect(dialog)
    settings.setValue(dialog._kdf_key(), "1,1,1")
    messages.answer = QMessageBox.StandardButton.No

    _type(dialog, PASSWORD)
    dialog.submit.click()

    assert len(messages.questions) == 1
    assert unlocked == []
    assert dialog.error.text() == ""
    assert settings.value(dialog._kdf_key()) == "1,1,1"


def test_costlier_key_derivation_accepted_unlocks_and_remembers_it(
    php_service, kdf, settings, store, tmp_path, qtbot, messages
):
    dialog = _remote_dialog(php_service, kdf, settings, store, tmp_path, qtbot)
    unlocked = _collect(dialog)
    settings.setValue(dialog._kdf_key(), "1,1,1")
    messages.answer = QMessageBox.StandardButton.Yes

    _type(dialog, PASSWORD)
    dialog.submit.click()

    assert len(messages.questions) == 1
    assert len(unlocked) == 1
    repository, _service = unlocked[0]
    header, _version = repository.get_header()
    assert settings.value(dialog._kdf_key()) == kdf_watch.encode(header)
    repository.close()


def test_same_or_first_key_derivation_asks_nothing(
    php_service, kdf, settings, store, tmp_path, qtbot, messages
):
    dialog = _remote_dialog(php_service, kdf, settings, store, tmp_path, qtbot)
    unlocked = _collect(dialog)

    # The first connection has nothing remembered to compare with.
    _type(dialog, PASSWORD)
    dialog.submit.click()

    assert messages.questions == []
    assert len(unlocked) == 1
    header, _version = unlocked[0][0].get_header()
    assert settings.value(dialog._kdf_key()) == kdf_watch.encode(header)
    unlocked[0][0].close()

    # The same cost as the remembered one is not asked again.
    again = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(again)
    unlocked = _collect(again)
    _type(again, PASSWORD)
    again.submit.click()

    assert messages.questions == []
    assert len(unlocked) == 1
    unlocked[0][0].close()


# Main window and the move between storages


def test_menu_offers_the_move_to_the_service_for_a_local_vault(
    local_vault, qtbot, board, store
):
    _repository, vault = local_vault
    window = _window(qtbot, vault, board, store)
    assert window.move_action.text() == ("Move the vault to the web service…")
    assert not window.move_action.icon().isNull()


def test_menu_offers_the_move_to_a_file_for_a_remote_vault(
    php_service, kdf, qtbot, board, store
):
    token = _new_remote_vault(php_service, kdf)
    repository, vault = _unlock_remote(php_service.url, token)
    try:
        window = _window(qtbot, vault, board, store)
        assert window.move_action.text() == ("Move the vault to a local file…")
    finally:
        repository.close()


def test_move_to_service_copies_the_vault_and_returns_the_address(
    php_service, local_vault, monkeypatch, store, parent, messages
):
    repository, vault = local_vault
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )

    result = web_service.move_to_service(parent, vault, store)

    assert result is not None
    assert result.remote_url == php_service.url
    assert result.path is None
    assert result.rename_after == repository.path
    assert repository.path.is_file()
    assert messages.informations[0].startswith("3 records")


def test_moved_copy_opens_with_the_token_and_the_same_password(
    php_service, local_vault, monkeypatch, store, parent, shown_tokens
):
    _repository, vault = local_vault
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )
    assert web_service.move_to_service(parent, vault, store) is not None

    token = store.get(php_service.url)
    assert token
    assert shown_tokens == [token]
    remote, copy = _unlock_remote(php_service.url, token)
    try:
        assert _data(copy) == _data(vault)
    finally:
        remote.close()


def test_failed_move_with_a_bad_invite_changes_nothing(
    php_service,
    local_vault,
    monkeypatch,
    store,
    parent,
    messages,
    shown_tokens,
):
    repository, vault = local_vault
    before = _data(vault)
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite="0" * 32,
        create=True,
    )

    result = web_service.move_to_service(parent, vault, store)

    assert result is None
    assert messages.warnings == [REFUSED]
    assert store.get(php_service.url) is None
    assert shown_tokens == []
    assert repository.path.is_file()
    local = SqliteRepository.open(repository.path)
    try:
        assert _data(VaultService.unlock(local, PASSWORD)) == before
    finally:
        local.close()


def test_failed_copy_revokes_the_new_vault_and_keeps_the_local_file(
    php_service, local_vault, monkeypatch, store, parent, messages
):
    repository, vault = local_vault
    known = new_token()
    monkeypatch.setattr(web_service, "new_token", lambda: known)

    def broken_copy(source, target):
        raise IntegrityError("the copy differs")

    monkeypatch.setattr(web_service, "copy_vault", broken_copy)
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )

    result = web_service.move_to_service(parent, vault, store)

    assert result is None
    assert messages.warnings == [describe(IntegrityError("x"))]
    assert store.get(php_service.url) is None
    remote = RemoteRepository(php_service.url, known)
    try:
        with pytest.raises(VaultError):
            remote.get_header()
    finally:
        remote.close()
    assert repository.path.is_file()


def test_refused_move_confirmation_creates_nothing(
    php_service, local_vault, monkeypatch, store, parent, messages
):
    _repository, vault = local_vault
    messages.answer = QMessageBox.StandardButton.No
    asked = _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )

    result = web_service.move_to_service(parent, vault, store)

    assert result is None
    assert len(messages.questions) == 1
    assert asked == []
    assert store.get(php_service.url) is None


def test_move_to_local_creates_a_new_file_and_keeps_the_service_copy(
    php_service, kdf, monkeypatch, store, parent, tmp_path, messages
):
    token = _new_remote_vault(php_service, kdf)
    remote, vault = _unlock_remote(php_service.url, token)
    target = tmp_path / "moved.msp"
    _answer_save(monkeypatch, str(target))
    try:
        result = web_service.move_to_local(parent, vault)
        expected = _data(vault)
    finally:
        remote.close()

    assert result == MoveResult(path=target)
    assert result.rename_after is None
    assert messages.informations and str(target) in messages.informations[0]
    local = SqliteRepository.open(target)
    try:
        assert _data(VaultService.unlock(local, PASSWORD)) == expected
    finally:
        local.close()
    copy, service = _unlock_remote(php_service.url, token)
    try:
        assert _data(service) == expected
    finally:
        copy.close()


PREFERENCES_ITEM = {"pt_BR": "Preferências…", "es": "Preferencias…"}
TRASH_ITEM = {"pt_BR": "Lixeira…", "es": "Papelera…"}
AUDIT_ITEM = {
    "pt_BR": "Auditoria de segurança…",
    "es": "Auditoría de seguridad…",
}


@pytest.mark.parametrize(
    ("language", "menu", "warning"),
    [
        (
            "pt_BR",
            "Mover o cofre para um arquivo local…",
            "Escolha um nome de arquivo que ainda não exista. Um cofre "
            "existente nunca é sobrescrito.",
        ),
        (
            "es",
            "Mover la bóveda a un archivo local…",
            "Elija un nombre de archivo que aún no exista. Una bóveda "
            "existente nunca se sobrescribe.",
        ),
    ],
)
def test_move_menu_and_overwrite_warning_are_translated(
    php_service,
    kdf,
    monkeypatch,
    store,
    parent,
    tmp_path,
    messages,
    board,
    qtbot,
    install,
    language,
    menu,
    warning,
):
    install(language)
    token = _new_remote_vault(php_service, kdf)
    remote, vault = _unlock_remote(php_service.url, token)
    existing = tmp_path / "taken.msp"
    existing.write_bytes(b"keep me")
    _answer_save(monkeypatch, str(existing))
    try:
        window = _window(qtbot, vault, board, store)
        texts = _file_menu_texts(window)
        # The move item is followed by a separator, Trash, a separator and
        # Preferences; the security audit now lives in the Tools menu.
        assert texts[-5] == menu
        assert texts[-3] == TRASH_ITEM[language]
        assert texts[-1] == PREFERENCES_ITEM[language]
        assert AUDIT_ITEM[language] not in texts
        assert web_service.move_to_local(parent, vault) is None
    finally:
        remote.close()

    assert messages.warnings == [warning]


def test_move_to_local_never_overwrites_an_existing_file(
    php_service, kdf, monkeypatch, store, parent, tmp_path, messages
):
    token = _new_remote_vault(php_service, kdf)
    existing = tmp_path / "taken.msp"
    existing.write_bytes(b"keep me")
    remote, vault = _unlock_remote(php_service.url, token)
    _answer_save(monkeypatch, str(existing))
    try:
        result = web_service.move_to_local(parent, vault)
    finally:
        remote.close()

    assert result is None
    assert messages.warnings == [NOT_OVERWRITTEN]
    assert existing.read_bytes() == b"keep me"


def test_cancelled_move_to_local_writes_nothing(
    php_service, kdf, monkeypatch, store, parent, tmp_path
):
    token = _new_remote_vault(php_service, kdf)
    remote, vault = _unlock_remote(php_service.url, token)
    _answer_save(monkeypatch, "")
    try:
        assert web_service.move_to_local(parent, vault) is None
    finally:
        remote.close()

    assert list(tmp_path.iterdir()) == []


# Controller: what the app remembers after a move


def test_moved_vault_renames_the_old_local_file_and_keeps_it(
    controller, settings, kdf, tmp_path, qtbot
):
    path = tmp_path / "vault.msp"
    _create_local(path, kdf)
    _open_local(controller, path)
    today = date.today()
    url = "https://vault.example"

    controller._moved(MoveResult(remote_url=url, rename_after=path))
    qtbot.waitUntil(lambda: controller.window is None, timeout=5000)

    renamed = tmp_path / f"vault {LOCAL_SUFFIX} {today:%Y-%m-%d}).msp"
    assert not path.exists()
    assert renamed.is_file()
    local = SqliteRepository.open(renamed)
    try:
        VaultService.unlock(local, PASSWORD)
    finally:
        local.close()
    assert settings.value("vault/mode") == "remote"
    assert settings.value("vault/remote_url") == url
    assert controller.unlock_dialog.remote_url == url


def test_moved_to_a_local_file_remembers_the_new_path(
    controller, settings, kdf, tmp_path, qtbot
):
    path = tmp_path / "vault.msp"
    _create_local(path, kdf)
    _open_local(controller, path)
    target = tmp_path / "other.msp"
    _create_local(target, kdf)

    controller._moved(MoveResult(path=target))
    qtbot.waitUntil(lambda: controller.window is None, timeout=5000)

    assert settings.value("vault/mode") == "local"
    assert settings.value("vault/last_path") == str(target)
    assert controller.unlock_dialog.path == target
    assert path.is_file()


def test_start_opens_the_service_dialog_for_a_remote_vault(
    controller, settings, qtbot
):
    url = "https://vault.example"
    settings.setValue("vault/mode", "remote")
    settings.setValue("vault/remote_url", url)

    controller.start()

    assert controller.unlock_dialog.remote_url == url
    assert controller.unlock_dialog.file_label.text() == url


def test_opening_a_remote_vault_remembers_the_normalized_address(
    controller, settings, kdf, php_service, qtbot
):
    token = _new_remote_vault(php_service, kdf)
    repository = RemoteRepository(php_service.url + "/", token)
    service = VaultService.unlock(repository, PASSWORD)

    controller._open(repository, service)

    assert settings.value("vault/mode") == "remote"
    assert settings.value("vault/remote_url") == php_service.url


def test_moving_twice_on_the_same_day_keeps_both_copies(
    controller, kdf, tmp_path, qtbot
):
    today = date.today()
    path = tmp_path / "vault.msp"
    for expected in (
        tmp_path / f"vault {LOCAL_SUFFIX} {today:%Y-%m-%d}).msp",
        tmp_path / f"vault {LOCAL_SUFFIX} {today:%Y-%m-%d} 2).msp",
    ):
        _create_local(path, kdf)
        _open_local(controller, path)
        controller._moved(
            MoveResult(remote_url="https://vault.example", rename_after=path)
        )
        qtbot.waitUntil(lambda: controller.window is None, timeout=5000)
        assert expected.is_file()
        assert not path.exists()


def _create_local(path: Path, kdf: KdfParams) -> None:
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()


def _open_local(controller: AppController, path: Path) -> None:
    repository = SqliteRepository.open(path)
    service = VaultService.unlock(repository, PASSWORD)
    controller._open(repository, service)


# Remembered token and address

SERVICE = "https://vault.example"
ENGLISH_INTRO = (
    "What is the web service",
    "How to use",
    "Vault that already exists",
    "New vault",
    "invite code",
    "access token",
    "The program",
    "The server",
    "Click Continue",
    "master password",
    "unlock screen",
    "keep a copy",
)


class _BrokenStore:
    """A credential store that cannot be read."""

    def get(self, account: str) -> str | None:
        raise SecretStoreError("the credential store failed")


def _cancel_connect(monkeypatch) -> list[ConnectDialog]:
    """Record the connection dialogs shown, and cancel each of them."""
    shown: list[ConnectDialog] = []

    def fake_exec(dialog):
        shown.append(dialog)
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(ConnectDialog, "exec", fake_exec)
    return shown


def test_saved_token_fills_the_connection_dialog(monkeypatch, store, parent):
    store.set(SERVICE, "saved-token")
    shown = _cancel_connect(monkeypatch)

    result = web_service.connect_to_service(parent, store, SERVICE)

    assert result is None
    assert shown[0].token() == "saved-token"


def test_address_without_saved_token_leaves_the_field_empty(
    monkeypatch, store, parent
):
    store.set("https://other.example", "other-token")
    shown = _cancel_connect(monkeypatch)

    web_service.connect_to_service(parent, store, SERVICE)

    assert shown[0].url() == SERVICE
    assert shown[0].token() == ""


def test_no_address_leaves_the_token_field_empty(monkeypatch, store, parent):
    store.set(SERVICE, "saved-token")
    shown = _cancel_connect(monkeypatch)

    web_service.connect_to_service(parent, store)

    assert shown[0].url() == ""
    assert shown[0].token() == ""


def test_unreadable_store_shows_the_dialog_with_an_empty_field(
    monkeypatch, parent, messages
):
    shown = _cancel_connect(monkeypatch)

    result = web_service.connect_to_service(parent, _BrokenStore(), SERVICE)

    assert result is None
    assert len(shown) == 1
    assert shown[0].token() == ""
    assert messages.warnings == []


def test_prefilled_token_lets_the_user_continue_at_once(qtbot):
    dialog = ConnectDialog(url=SERVICE, token="saved-token")
    qtbot.addWidget(dialog)

    assert dialog.token() == "saved-token"
    assert dialog.ok_button.isEnabled()


# Explanation at the top of the connection dialog


def _intro_label(dialog: ConnectDialog) -> QLabel:
    """Return the explanatory label, the only one written in rich text."""
    labels = [
        label
        for label in dialog.findChildren(QLabel)
        if label.textFormat() == Qt.TextFormat.RichText
    ]
    assert len(labels) == 1
    return labels[0]


def _plain(label: QLabel) -> str:
    document = QTextDocument()
    document.setHtml(label.text())
    return document.toPlainText()


def test_explanation_is_rich_text_with_word_wrap(qtbot):
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)

    label = _intro_label(dialog)

    assert label.wordWrap()
    assert "<b>What is the web service?</b>" in label.text()
    assert "What is the web service?" in _plain(label)


@pytest.mark.parametrize(
    ("language", "title"),
    [
        ("pt_BR", "O que é o serviço web?"),
        ("es", "¿Qué es el servicio web?"),
    ],
)
def test_explanation_is_translated_without_english_left(
    qtbot, install, language, title
):
    install(language)
    dialog = ConnectDialog()
    qtbot.addWidget(dialog)

    label = _intro_label(dialog)

    text = _plain(label)
    assert title in text
    assert [phrase for phrase in ENGLISH_INTRO if phrase in text] == []
    assert label.wordWrap()


# Unlock screen with a remembered service, end to end


def _start_on_local_vault(controller, settings, kdf, tmp_path) -> None:
    """Start the app with a local vault as the last one used."""
    path = tmp_path / "vault.msp"
    _create_local(path, kdf)
    settings.setValue("vault/last_path", str(path))
    controller.start()


def _reopen(qapp, settings, kdf, store) -> AppController:
    """Start a new controller on the same settings, like a new run."""
    controller = AppController(qapp, settings, kdf, secrets=store)
    controller.start()
    return controller


def _close(qapp, controller: AppController) -> None:
    controller.unlock_dialog.close()
    controller._release()
    qapp.removeEventFilter(controller)


def test_chosen_service_reopens_after_closing_the_unlock_screen(
    controller, settings, kdf, php_service, store, monkeypatch, tmp_path
):
    _start_on_local_vault(controller, settings, kdf, tmp_path)
    token = _new_remote_vault(php_service, kdf)
    _answer_connect(monkeypatch, php_service.url, token=token)
    controller.unlock_dialog.service_action.trigger()
    assert settings.value("vault/mode") == "remote"
    controller.unlock_dialog.reject()

    shown = _cancel_connect(monkeypatch)
    reopened = _reopen(controller._app, settings, kdf, store)
    try:
        dialog = reopened.unlock_dialog
        assert dialog.remote_url == php_service.url
        assert not dialog.creating
        assert dialog.file_label.text() == php_service.url
        dialog.service_action.trigger()
        assert shown[0].url() == php_service.url
        assert shown[0].token() == token
    finally:
        _close(controller._app, reopened)


def test_empty_service_vault_reopens_for_creating(
    controller, settings, kdf, php_service, store, monkeypatch, tmp_path
):
    _start_on_local_vault(controller, settings, kdf, tmp_path)
    _answer_connect(
        monkeypatch,
        php_service.url,
        invite=php_service.invite(),
        create=True,
    )
    controller.unlock_dialog.service_action.trigger()
    controller.unlock_dialog.reject()

    reopened = _reopen(controller._app, settings, kdf, store)
    try:
        dialog = reopened.unlock_dialog
        assert dialog.remote_url == php_service.url
        assert dialog.creating
        assert dialog.submit.text() == "Create vault"
        assert not dialog.repeat.isHidden()
        assert store.get(php_service.url)
    finally:
        _close(controller._app, reopened)


def test_offline_remembered_service_still_opens_the_unlock_screen(
    qtbot, kdf, settings, store, tmp_path
):
    address = _free_address()
    store.set(address, "token")
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=address,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)

    assert dialog.remote_url == address
    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    assert dialog.error.isHidden()


@pytest.mark.parametrize("saved", [None, "wrong-token"], ids=["none", "wrong"])
def test_unusable_saved_token_opens_the_vault_for_unlocking(
    php_service, kdf, settings, store, tmp_path, qtbot, saved
):
    _new_remote_vault(php_service, kdf)
    if saved is not None:
        store.set(php_service.url, saved)
    dialog = UnlockDialog(
        tmp_path / "unused.msp",
        kdf,
        remote_url=php_service.url,
        settings=settings,
        secrets=store,
    )
    qtbot.addWidget(dialog)

    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
