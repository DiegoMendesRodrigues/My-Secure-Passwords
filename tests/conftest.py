"""Fixtures shared by the vault test suites."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

from my_secure_passwords.core import crypto
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams, VaultHeader
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from php_service import PhpService, php_command

# The production Argon2id cost takes seconds per call, so tests never use
# the defaults.
FAST_KDF = {"memory_kib": 65536, "time_cost": 3}


# Tests never use the real screen or clipboard.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def restore_theme() -> Iterator[None]:
    """Put back the application style sheet after each test.

    Tests that apply the theme change the application style sheet; this
    fixture keeps one test from leaking into the next.
    """
    app = QApplication.instance()
    style = app.styleSheet() if app is not None else ""
    yield
    app = QApplication.instance()
    if app is not None:
        app.setStyleSheet(style)


@pytest.fixture(autouse=True)
def no_modal_dialogs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never show a real modal dialog, which would wait for a person.

    The message boxes answer at once with their default (No for questions)
    and ``QDialog.exec`` returns as if the dialog was cancelled. A test that
    needs another answer replaces these again, and records what it needs.
    """
    buttons = QMessageBox.StandardButton
    answers = {
        "warning": buttons.Ok,
        "information": buttons.Ok,
        "critical": buttons.Ok,
        "question": buttons.No,
    }
    for name, answer in answers.items():
        monkeypatch.setattr(
            QMessageBox,
            name,
            staticmethod(lambda *args, _answer=answer, **kwargs: _answer),
        )
    monkeypatch.setattr(
        QDialog,
        "exec",
        lambda self, *args, **kwargs: QDialog.DialogCode.Rejected,
    )


@pytest.fixture(autouse=True)
def no_process_protection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the test process out of the real memory and capture protection.

    The protection would deny other programs access to the process, and
    hide the windows from the screen, so the tests run with it turned off.
    Tests that need the real logic remove the variable themselves.
    """
    monkeypatch.setenv("MSP_NO_PROTECTION", "1")


@pytest.fixture
def kdf() -> KdfParams:
    """Return reduced Argon2id parameters with a fresh salt."""
    return crypto.new_kdf_params(**FAST_KDF)


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    """Return the path of the vault file used by a test."""
    return tmp_path / "vault.db"


@pytest.fixture(scope="session")
def php_service(tmp_path_factory) -> Iterator[PhpService]:
    """Yield the PHP web service running on SQLite, or skip the test."""
    command = php_command()
    if command is None:
        pytest.skip("PHP with pdo_sqlite is not available")
    service = PhpService(command, tmp_path_factory.mktemp("php_service"))
    yield service
    service.stop()


@pytest.fixture(params=["sqlite", "remote"])
def repository(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[VaultRepository]:
    """Yield an empty repository, on a local file and on the service.

    Contract tests depend only on this fixture, so every storage runs
    the same tests.
    """
    if request.param == "sqlite":
        storage = SqliteRepository.create(tmp_path / "vault.db")
    else:
        service = request.getfixturevalue("php_service")
        storage = RemoteRepository.create(
            service.url, service.invite(), new_token()
        )
    yield storage
    storage.close()


@pytest.fixture
def header(kdf: KdfParams) -> VaultHeader:
    """Return the header of a new vault."""
    header, _dek = crypto.create_vault("first password", kdf)
    return header


@pytest.fixture
def other_header(kdf: KdfParams) -> VaultHeader:
    """Return the header of another new vault."""
    header, _dek = crypto.create_vault("second password", kdf)
    return header
