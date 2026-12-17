"""Tests of the unlock screen: creating and opening a vault."""

from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QFileDialog, QFrame, QToolButton

from my_secure_passwords.config import APP_NAME, MIN_MASTER_PASSWORD_LENGTH
from my_secure_passwords.core.credential_store import MemoryCredentialStore
from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    AuthError,
    NotFoundError,
    RemoteError,
    SecretStoreError,
    UnlockError,
    ValidationError,
    VaultError,
)
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.views import unlock_dialog as unlock_view
from my_secure_passwords.ui.views import web_service
from my_secure_passwords.ui.views.unlock_dialog import (
    VAULT_FILTER,
    UnlockDialog,
)

PASSWORD = "correct horse battery"
WARNING = (
    "The master password cannot be recovered. If you forget it, the vault "
    f"is lost. Use at least {MIN_MASTER_PASSWORD_LENGTH} characters."
)


@pytest.fixture(autouse=True)
def no_real_file_dialog(monkeypatch):
    """Fail loudly if a test opens a real file dialog."""

    def refuse(*args, **kwargs):
        raise AssertionError("a real file dialog was opened")

    monkeypatch.setattr(QFileDialog, "getOpenFileName", refuse)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", refuse)


@pytest.fixture
def vault_file(tmp_path: Path) -> Path:
    """Return a path inside a folder that does not exist yet."""
    return tmp_path / "Documents" / "My Secure Passwords" / "vault.msp"


@pytest.fixture
def existing_vault(vault_file: Path, kdf: KdfParams) -> Path:
    """Create a vault with ``PASSWORD`` and return its path."""
    repository = SqliteRepository.create(vault_file)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()
    return vault_file


@pytest.fixture
def opened():
    """Collect the repositories handed over by the dialogs, closed later."""
    repositories = []
    yield repositories
    for repository in repositories:
        repository.close()


def _collect(dialog: UnlockDialog, opened: list) -> list:
    """Record what the dialog unlocks; the list receives every service."""
    services: list = []

    def on_unlocked(repository, service):
        opened.append(repository)
        services.append(service)

    dialog.unlocked.connect(on_unlocked)
    return services


def _type(dialog, password, repeat=None):
    """Type a password, and the same text as its repetition by default."""
    dialog.password.setText(password)
    dialog.repeat.setText(password if repeat is None else repeat)


def _answer_open(monkeypatch, name: str) -> None:
    """Make the open dialog answer ``name``; an empty name is a cancel."""
    answer = (name, VAULT_FILTER if name else "")
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args, **kwargs: answer
    )


def _answer_save(monkeypatch, name: str) -> None:
    """Make the save dialog answer ``name``; an empty name is a cancel."""
    answer = (name, VAULT_FILTER if name else "")
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *args, **kwargs: answer
    )


def _menu_texts(dialog) -> list[str]:
    """Return the texts of the files menu, separators as empty strings."""
    return [action.text() for action in dialog.files_menu.actions()]


# Header and file menu


def test_header_shows_the_logo_and_the_app_name(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    assert dialog.title.objectName() == "appTitle"
    assert dialog.title.text() == APP_NAME
    assert not dialog.logo.pixmap().isNull()
    assert dialog.logo.accessibleName() == APP_NAME


def test_header_shows_the_vault_path(qtbot, existing_vault, kdf):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    assert dialog.file_label.text() == str(existing_vault)


def test_separator_line_is_drawn_under_the_header(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    separator = dialog.findChild(QFrame, "separator")
    assert separator is not None
    assert not separator.isHidden()


def test_source_button_is_an_icon_only_menu_button(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    button = dialog.source_button
    assert isinstance(button, QToolButton)
    assert button.text() == ""
    assert not button.icon().isNull()
    assert button.toolTip() == "Choose where the passwords are"
    assert button.menu() is dialog.files_menu
    assert button.popupMode() == QToolButton.ToolButtonPopupMode.InstantPopup


def test_files_menu_lists_open_new_restore_and_the_service(
    qtbot, vault_file, kdf
):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    actions = dialog.files_menu.actions()
    assert actions[0] is dialog.open_action
    assert actions[1] is dialog.new_action
    assert actions[2] is dialog.restore_action
    assert actions[3].isSeparator()
    assert actions[4] is dialog.service_action
    assert _menu_texts(dialog) == [
        "Open another file…",
        "New vault…",
        "Restore a backup…",
        "",
        "Use the web service…",
    ]


def test_files_menu_actions_have_icons(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    for action in (
        dialog.open_action,
        dialog.new_action,
        dialog.restore_action,
        dialog.service_action,
    ):
        assert not action.icon().isNull()


def test_web_service_action_is_enabled_and_opens_the_connection(
    qtbot, vault_file, kdf, monkeypatch
):
    calls = []

    def connect(parent, store, url=""):
        calls.append((parent, store, url))
        return None

    monkeypatch.setattr(web_service, "connect_to_service", connect)
    store = MemoryCredentialStore()
    dialog = UnlockDialog(vault_file, kdf, secrets=store)
    qtbot.addWidget(dialog)
    assert dialog.service_action.isEnabled()

    dialog.service_action.trigger()

    assert calls == [(dialog, store, "")]
    assert dialog.remote_url is None


def test_error_row_is_hidden_without_an_error(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    assert dialog.error.text() == ""
    assert dialog.error.isHidden()


# Creating a vault


def test_missing_file_offers_to_create_a_vault(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    assert dialog.creating
    assert dialog.title.text() == APP_NAME
    assert dialog.submit.text() == "Create vault"
    assert not dialog.repeat.isHidden()
    assert not dialog.strength.isHidden()
    assert not dialog.warning.isHidden()
    assert dialog.warning.text() == WARNING


def test_creation_shows_the_strength_bar_and_repeat_field(
    qtbot, vault_file, kdf
):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    assert not dialog.strength.isHidden()
    assert not dialog.repeat.isHidden()


def test_short_password_cannot_create(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "1234567")
    assert not dialog.submit.isEnabled()
    dialog.submit.click()
    assert not vault_file.exists()


def test_password_of_the_minimum_length_can_create(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "12345678")
    assert dialog.submit.isEnabled()


def test_different_repeat_cannot_create(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD, repeat=PASSWORD + "!")
    assert not dialog.submit.isEnabled()
    dialog.submit.click()
    assert not vault_file.exists()


def test_creating_writes_the_file_and_unlocks(qtbot, vault_file, kdf, opened):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    services = _collect(dialog, opened)
    _type(dialog, PASSWORD)
    dialog.submit.click()
    assert vault_file.is_file()
    assert len(services) == 1
    assert not services[0].is_locked
    assert services[0].categories() == []
    assert opened[0].path == vault_file


def test_created_vault_opens_with_the_same_password(
    qtbot, vault_file, kdf, opened
):
    first = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(first)
    _collect(first, opened)
    _type(first, PASSWORD)
    first.submit.click()

    second = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(second)
    services = _collect(second, opened)
    _type(second, PASSWORD, repeat="")
    second.submit.click()
    assert len(services) == 1


def test_password_fields_are_cleared_after_success(
    qtbot, vault_file, kdf, opened
):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _collect(dialog, opened)
    _type(dialog, PASSWORD)
    dialog.submit.click()
    assert dialog.password.text() == ""
    assert dialog.repeat.text() == ""


def test_creation_failure_leaves_no_file(qtbot, vault_file, kdf, monkeypatch):
    def fail(cls, repository, password, kdf=None):
        raise OSError("disk full")

    monkeypatch.setattr(VaultService, "create", classmethod(fail))
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    dialog.submit.click()
    assert not vault_file.exists()
    assert dialog.error.text() == "The operation failed."
    assert not dialog.error.isHidden()
    assert dialog.creating


@pytest.mark.parametrize(
    "error",
    [OSError("read only"), AlreadyExistsError("exists")],
    ids=["os-error", "already-exists"],
)
def test_any_creation_error_removes_the_new_file(
    qtbot, vault_file, kdf, monkeypatch, error
):
    def fail(cls, repository, password, kdf=None):
        raise error

    monkeypatch.setattr(VaultService, "create", classmethod(fail))
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    dialog.submit.click()
    assert not vault_file.exists()
    assert dialog.error.text()


def test_failed_creation_does_not_emit_unlocked(
    qtbot, vault_file, kdf, monkeypatch
):
    def fail(cls, repository, password, kdf=None):
        raise ValidationError("no")

    monkeypatch.setattr(VaultService, "create", classmethod(fail))
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    with qtbot.assertNotEmitted(dialog.unlocked):
        dialog.submit.click()


# Cancel


def test_cancel_button_is_labelled_and_never_the_default(
    qtbot, vault_file, kdf
):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    assert dialog.cancel.text() == "Cancel"
    assert not dialog.cancel.autoDefault()
    assert dialog.submit.isDefault()
    assert dialog.submit.property("tall") is True
    assert dialog.cancel.property("tall") is True


def test_cancel_rejects_the_dialog(qtbot, vault_file, kdf, opened):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    services = _collect(dialog, opened)
    with qtbot.waitSignal(dialog.rejected, timeout=1000):
        dialog.cancel.click()
    assert services == []


def test_cancel_while_creating_writes_nothing(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    with qtbot.waitSignal(dialog.rejected, timeout=1000):
        dialog.cancel.click()
    assert not vault_file.exists()


def test_cancel_while_unlocking_leaves_the_vault_untouched(
    qtbot, existing_vault, kdf
):
    before = existing_vault.read_bytes()
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "wrong password", repeat="")
    with qtbot.waitSignal(dialog.rejected, timeout=1000):
        dialog.cancel.click()
    assert existing_vault.read_bytes() == before


# Unlocking a vault


def test_existing_file_offers_to_unlock(qtbot, existing_vault, kdf):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    assert not dialog.creating
    assert dialog.title.text() == APP_NAME
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert dialog.strength.isHidden()
    assert dialog.warning.isHidden()


def test_empty_password_cannot_unlock(qtbot, existing_vault, kdf):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    assert not dialog.submit.isEnabled()
    dialog.password.setText("x")
    assert dialog.submit.isEnabled()


def test_correct_password_unlocks(qtbot, existing_vault, kdf, opened):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    services = _collect(dialog, opened)
    _type(dialog, PASSWORD, repeat="")
    dialog.submit.click()
    assert len(services) == 1
    assert not services[0].is_locked


def test_wrong_password_shows_an_error(qtbot, existing_vault, kdf):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "wrong password", repeat="")
    with qtbot.assertNotEmitted(dialog.unlocked):
        dialog.submit.click()
    assert dialog.error.text() == (
        "Wrong password, or the vault file was modified."
    )
    assert not dialog.error.isHidden()


def test_wrong_password_does_not_modify_the_file(qtbot, existing_vault, kdf):
    before = existing_vault.read_bytes()
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "wrong password", repeat="")
    dialog.submit.click()
    assert existing_vault.read_bytes() == before


def test_wrong_password_leaves_the_folder_unchanged(
    qtbot, existing_vault, kdf
):
    folder = existing_vault.parent
    before = sorted(folder.iterdir())
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "wrong password", repeat="")
    dialog.submit.click()
    assert sorted(folder.iterdir()) == before


def test_unlock_error_from_the_service_is_shown(
    qtbot, existing_vault, kdf, monkeypatch
):
    def fail(cls, repository, password):
        raise UnlockError("could not unlock the vault")

    monkeypatch.setattr(VaultService, "unlock", classmethod(fail))
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD, repeat="")
    dialog.submit.click()
    assert dialog.error.text() == (
        "Wrong password, or the vault file was modified."
    )


def test_file_that_is_not_a_vault_is_reported(qtbot, vault_file, kdf):
    vault_file.parent.mkdir(parents=True)
    vault_file.write_bytes(b"this is not a vault")
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD, repeat="")
    dialog.submit.click()
    assert dialog.error.text() == "The file is not a supported vault."
    assert vault_file.read_bytes() == b"this is not a vault"


def test_choosing_an_existing_file_as_new_never_overwrites_it(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    before = existing_vault.read_bytes()
    dialog = UnlockDialog(tmp_path / "new.msp", kdf)
    qtbot.addWidget(dialog)
    _answer_save(monkeypatch, str(existing_vault))
    dialog.new_action.trigger()
    assert dialog.path == existing_vault
    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    _type(dialog, "another password", repeat="")
    dialog.submit.click()
    assert existing_vault.read_bytes() == before


# Switching between opening and creating


def test_open_another_file_switches_to_unlock_mode(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _answer_open(monkeypatch, str(existing_vault))
    dialog.open_action.trigger()
    assert dialog.path == existing_vault
    assert dialog.file_label.text() == str(existing_vault)
    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert dialog.strength.isHidden()
    assert dialog.warning.isHidden()


def test_new_vault_switches_to_create_mode(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    fresh = tmp_path / "fresh.msp"
    _answer_save(monkeypatch, str(fresh))
    dialog.new_action.trigger()
    assert dialog.path == fresh
    assert dialog.creating
    assert dialog.submit.text() == "Create vault"
    assert not dialog.repeat.isHidden()
    assert not dialog.strength.isHidden()
    assert not dialog.warning.isHidden()


def test_switching_modes_clears_the_typed_passwords(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD, repeat="")
    _answer_save(monkeypatch, str(tmp_path / "fresh.msp"))
    dialog.new_action.trigger()
    assert dialog.password.text() == ""
    assert dialog.repeat.text() == ""
    assert not dialog.submit.isEnabled()


def test_switching_modes_hides_a_previous_error(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    _type(dialog, "wrong password", repeat="")
    dialog.submit.click()
    assert not dialog.error.isHidden()
    _answer_save(monkeypatch, str(tmp_path / "fresh.msp"))
    dialog.new_action.trigger()
    assert dialog.error.text() == ""
    assert dialog.error.isHidden()


def test_switching_back_to_unlock_mode_restores_the_fields(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _answer_open(monkeypatch, str(existing_vault))
    dialog.open_action.trigger()
    _answer_save(monkeypatch, str(tmp_path / "fresh.msp"))
    dialog.new_action.trigger()
    assert dialog.submit.text() == "Create vault"
    _answer_open(monkeypatch, str(existing_vault))
    dialog.open_action.trigger()
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert dialog.warning.isHidden()


def test_unlocking_after_switching_to_an_existing_vault(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path, opened
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    services = _collect(dialog, opened)
    _answer_open(monkeypatch, str(existing_vault))
    dialog.open_action.trigger()
    _type(dialog, PASSWORD, repeat="")
    dialog.submit.click()
    assert len(services) == 1


def test_cancelled_open_keeps_the_current_file(
    qtbot, kdf, monkeypatch, tmp_path
):
    current = tmp_path / "missing.msp"
    dialog = UnlockDialog(current, kdf)
    qtbot.addWidget(dialog)
    _answer_open(monkeypatch, "")
    dialog.open_action.trigger()
    assert dialog.path == current
    assert dialog.creating


def test_cancelled_new_file_keeps_the_current_file(
    qtbot, kdf, monkeypatch, tmp_path
):
    current = tmp_path / "missing.msp"
    dialog = UnlockDialog(current, kdf)
    qtbot.addWidget(dialog)
    _answer_save(monkeypatch, "")
    dialog.new_action.trigger()
    assert dialog.path == current


def test_new_file_without_extension_gets_the_vault_extension(
    qtbot, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _answer_save(monkeypatch, str(tmp_path / "passwords"))
    dialog.new_action.trigger()
    assert dialog.path == tmp_path / "passwords.msp"


def test_new_file_keeps_its_own_extension(qtbot, kdf, monkeypatch, tmp_path):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _answer_save(monkeypatch, str(tmp_path / "copy.msp"))
    dialog.new_action.trigger()
    assert dialog.path == tmp_path / "copy.msp"


def test_switching_file_clears_the_typed_passwords(qtbot, kdf, tmp_path):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    dialog.set_path(tmp_path / "other.msp")
    assert dialog.password.text() == ""
    assert dialog.repeat.text() == ""
    assert not dialog.submit.isEnabled()


# Remembering the web service

REMOTE = "https://vault.example"
TOKEN = "saved-access-token"


class _Stub:
    """Stand-in for the connection the unlock screen uses to probe a vault.

    ``error`` is raised by the header request when it is set; ``tokens``
    keeps the token of each connection and ``closed`` counts the closes.
    """

    def __init__(self) -> None:
        self.error: Exception | None = None
        self.tokens: list[str] = []
        self.closed = 0


class _BrokenStore:
    """A credential store that cannot be read."""

    def get(self, account: str) -> str | None:
        raise SecretStoreError("the credential store failed")


@pytest.fixture
def stub(monkeypatch, header) -> _Stub:
    """Replace the web service connection, so nothing goes to the network."""
    answers = _Stub()

    class StubRepository:
        def __init__(self, url, token, client=None):
            answers.tokens.append(token)

        def get_header(self):
            if answers.error is not None:
                raise answers.error
            return header, 1

        def close(self):
            answers.closed += 1

    monkeypatch.setattr(unlock_view, "RemoteRepository", StubRepository)
    return answers


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    """Return settings stored in a temporary file, never the registry."""
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture
def saved() -> MemoryCredentialStore:
    """Return a credential store that holds the token of ``REMOTE``."""
    store = MemoryCredentialStore()
    store.set(REMOTE, TOKEN)
    return store


def _remembered(qtbot, vault_file, kdf, settings, secrets) -> UnlockDialog:
    """Return the unlock screen opened on the remembered service."""
    dialog = UnlockDialog(
        vault_file,
        kdf,
        remote_url=REMOTE,
        settings=settings,
        secrets=secrets,
    )
    qtbot.addWidget(dialog)
    return dialog


@pytest.mark.parametrize("empty", [True, False], ids=["empty", "with-data"])
def test_chosen_service_is_remembered_before_unlocking(
    qtbot, vault_file, kdf, settings, monkeypatch, empty
):
    monkeypatch.setattr(
        web_service,
        "connect_to_service",
        lambda *args, **kwargs: (REMOTE, empty),
    )
    dialog = UnlockDialog(
        vault_file,
        kdf,
        settings=settings,
        secrets=MemoryCredentialStore(),
    )
    qtbot.addWidget(dialog)
    with qtbot.assertNotEmitted(dialog.unlocked):
        dialog.service_action.trigger()

    assert settings.value("vault/mode") == "remote"
    assert settings.value("vault/remote_url") == REMOTE
    assert dialog.remote_url == REMOTE
    assert dialog.creating is empty


def test_cancelled_service_choice_writes_no_settings(
    qtbot, vault_file, kdf, settings, monkeypatch
):
    monkeypatch.setattr(
        web_service, "connect_to_service", lambda *args, **kwargs: None
    )
    dialog = UnlockDialog(
        vault_file,
        kdf,
        settings=settings,
        secrets=MemoryCredentialStore(),
    )
    qtbot.addWidget(dialog)

    dialog.service_action.trigger()

    assert dialog.remote_url is None
    assert not settings.contains("vault/mode")
    assert not settings.contains("vault/remote_url")


def test_service_without_a_vault_header_opens_for_creating(
    qtbot, vault_file, kdf, settings, saved, stub
):
    stub.error = NotFoundError("no vault yet")

    dialog = _remembered(qtbot, vault_file, kdf, settings, saved)

    assert dialog.creating
    assert dialog.submit.text() == "Create vault"
    assert not dialog.repeat.isHidden()
    assert not dialog.strength.isHidden()
    assert not dialog.warning.isHidden()
    assert stub.closed == 1


def test_service_with_a_vault_opens_for_unlocking(
    qtbot, vault_file, kdf, settings, saved, stub
):
    dialog = _remembered(qtbot, vault_file, kdf, settings, saved)

    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert stub.closed == 1


@pytest.mark.parametrize(
    "error",
    [
        RemoteError("the web service cannot be reached"),
        AuthError("the web service refused the access token"),
        VaultError("unexpected answer"),
        RuntimeError("unexpected failure"),
    ],
    ids=["offline", "refused", "vault-error", "unexpected"],
)
def test_unreachable_service_opens_for_unlocking_without_raising(
    qtbot, vault_file, kdf, settings, saved, stub, error
):
    stub.error = error

    dialog = _remembered(qtbot, vault_file, kdf, settings, saved)

    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert dialog.error.isHidden()
    assert stub.closed == 1


def test_probe_sends_the_saved_token(
    qtbot, vault_file, kdf, settings, saved, stub
):
    _remembered(qtbot, vault_file, kdf, settings, saved)

    assert stub.tokens == [TOKEN]


def test_probe_without_saved_token_sends_an_empty_token(
    qtbot, vault_file, kdf, settings, stub
):
    stub.error = AuthError("the web service refused the access token")

    dialog = _remembered(
        qtbot, vault_file, kdf, settings, MemoryCredentialStore()
    )

    assert stub.tokens == [""]
    assert dialog.submit.text() == "Unlock"


def test_unreadable_credential_store_opens_for_unlocking(
    qtbot, vault_file, kdf, settings, stub
):
    dialog = _remembered(qtbot, vault_file, kdf, settings, _BrokenStore())

    assert stub.tokens == []
    assert stub.closed == 0
    assert dialog.submit.text() == "Unlock"
