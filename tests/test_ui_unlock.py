"""Tests of the unlock screen: creating and opening a vault."""

from pathlib import Path

import pytest
from PySide6.QtWidgets import QFileDialog, QPushButton

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    UnlockError,
    ValidationError,
)
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.views.unlock_dialog import (
    VAULT_FILTER,
    UnlockDialog,
)

PASSWORD = "correct horse battery"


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


def _button(dialog, prefix):
    """Return the button whose text starts with ``prefix``."""
    for button in dialog.findChildren(QPushButton):
        if button.text().startswith(prefix):
            return button
    raise AssertionError(f"no button starts with {prefix!r}")


# Creating a vault


def test_missing_file_offers_to_create_a_vault(qtbot, vault_file, kdf):
    dialog = UnlockDialog(vault_file, kdf)
    qtbot.addWidget(dialog)
    assert dialog.creating
    assert dialog.title.text() == "Create your vault"
    assert dialog.submit.text() == "Create vault"
    assert not dialog.repeat.isHidden()
    assert not dialog.strength.isHidden()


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


# Unlocking a vault


def test_existing_file_offers_to_unlock(qtbot, existing_vault, kdf):
    dialog = UnlockDialog(existing_vault, kdf)
    qtbot.addWidget(dialog)
    assert not dialog.creating
    assert dialog.title.text() == "Unlock your vault"
    assert dialog.submit.text() == "Unlock"
    assert dialog.repeat.isHidden()
    assert dialog.strength.isHidden()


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
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (str(existing_vault), VAULT_FILTER),
    )
    _button(dialog, "New vault").click()
    assert dialog.path == existing_vault
    assert not dialog.creating
    assert dialog.submit.text() == "Unlock"
    _type(dialog, "another password", repeat="")
    dialog.submit.click()
    assert existing_vault.read_bytes() == before


# Choosing files


def test_open_another_file_switches_the_dialog(
    qtbot, existing_vault, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda *args, **kwargs: (str(existing_vault), VAULT_FILTER),
    )
    _button(dialog, "Open another").click()
    assert dialog.path == existing_vault
    assert dialog.file_label.text() == str(existing_vault)


def test_cancelled_open_keeps_the_current_file(
    qtbot, kdf, monkeypatch, tmp_path
):
    current = tmp_path / "missing.msp"
    dialog = UnlockDialog(current, kdf)
    qtbot.addWidget(dialog)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args, **kwargs: ("", "")
    )
    _button(dialog, "Open another").click()
    assert dialog.path == current


def test_cancelled_new_file_keeps_the_current_file(
    qtbot, kdf, monkeypatch, tmp_path
):
    current = tmp_path / "missing.msp"
    dialog = UnlockDialog(current, kdf)
    qtbot.addWidget(dialog)
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *args, **kwargs: ("", "")
    )
    _button(dialog, "New vault").click()
    assert dialog.path == current


def test_new_file_without_extension_gets_the_vault_extension(
    qtbot, kdf, monkeypatch, tmp_path
):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    chosen = str(tmp_path / "passwords")
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (chosen, VAULT_FILTER),
    )
    _button(dialog, "New vault").click()
    assert dialog.path == tmp_path / "passwords.msp"


def test_new_file_keeps_its_own_extension(qtbot, kdf, monkeypatch, tmp_path):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    chosen = str(tmp_path / "copy.msp")
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (chosen, VAULT_FILTER),
    )
    _button(dialog, "New vault").click()
    assert dialog.path == tmp_path / "copy.msp"


def test_switching_file_clears_the_typed_passwords(qtbot, kdf, tmp_path):
    dialog = UnlockDialog(tmp_path / "missing.msp", kdf)
    qtbot.addWidget(dialog)
    _type(dialog, PASSWORD)
    dialog.set_path(tmp_path / "other.msp")
    assert dialog.password.text() == ""
    assert dialog.repeat.text() == ""
    assert not dialog.submit.isEnabled()
