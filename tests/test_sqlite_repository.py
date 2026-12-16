"""Tests specific to the SQLite storage of a vault."""

import sqlite3
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    ConflictError,
    NotFoundError,
    VaultFormatError,
)
from my_secure_passwords.core.vault_format import RecordType, VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord
from my_secure_passwords.models.sqlite_repository import (
    SCHEMA_VERSION,
    SqliteRepository,
)

FOREIGN_APPLICATION_ID = 0x12345678
BLOB = b"opaque ciphertext"


@pytest.fixture
def track() -> Iterator[Callable[[SqliteRepository], SqliteRepository]]:
    """Close every repository a test opens, even after a failure."""
    opened: list[SqliteRepository] = []

    def keep(repository: SqliteRepository) -> SqliteRepository:
        opened.append(repository)
        return repository

    yield keep
    for repository in opened:
        repository.close()


def run_sql(path: Path, *statements: str) -> None:
    """Run statements on the file with a plain sqlite3 connection."""
    connection = sqlite3.connect(path)
    try:
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    finally:
        connection.close()


def category_record() -> EncryptedRecord:
    """Return a root category record with a fixed blob."""
    return EncryptedRecord(
        id=uuid.uuid4(),
        type=RecordType.CATEGORY,
        parent_id=None,
        depth=0,
        blob=BLOB,
    )


# Create and open


def test_create_writes_a_new_file(vault_path: Path, track):
    track(SqliteRepository.create(vault_path))
    assert vault_path.is_file()


def test_create_makes_missing_folders(tmp_path: Path, track):
    path = tmp_path / "nested" / "folder" / "vault.db"
    track(SqliteRepository.create(path))
    assert path.is_file()


def test_create_refuses_an_existing_file(vault_path: Path, track):
    vault_path.write_bytes(b"keep me")
    with pytest.raises(AlreadyExistsError):
        SqliteRepository.create(vault_path)
    assert vault_path.read_bytes() == b"keep me"


def test_open_accepts_a_created_vault(vault_path: Path, track):
    track(SqliteRepository.create(vault_path)).close()
    track(SqliteRepository.open(vault_path))


def test_open_missing_file_raises_not_found(vault_path: Path):
    with pytest.raises(NotFoundError):
        SqliteRepository.open(vault_path)
    assert not vault_path.exists()


def test_open_empty_file_is_not_a_vault(vault_path: Path):
    vault_path.touch()
    with pytest.raises(VaultFormatError):
        SqliteRepository.open(vault_path)


def test_open_text_file_is_not_a_vault(vault_path: Path):
    vault_path.write_bytes(b"this is plain text, not a database\n" * 20)
    with pytest.raises(VaultFormatError):
        SqliteRepository.open(vault_path)


def test_open_database_of_another_application(vault_path: Path):
    run_sql(
        vault_path,
        "CREATE TABLE notes (id INTEGER PRIMARY KEY)",
        f"PRAGMA application_id = {FOREIGN_APPLICATION_ID}",
    )
    with pytest.raises(VaultFormatError):
        SqliteRepository.open(vault_path)


def test_open_unsupported_schema_version(vault_path: Path, track):
    track(SqliteRepository.create(vault_path)).close()
    run_sql(vault_path, f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(VaultFormatError):
        SqliteRepository.open(vault_path)


# Persistence


def test_vault_survives_reopening(
    vault_path: Path, track, header: VaultHeader
):
    first = track(SqliteRepository.create(vault_path))
    first.put_header(header, 0)
    stored = first.upsert(category_record(), 0)
    first.close()

    reopened = track(SqliteRepository.open(vault_path))
    assert reopened.get_header() == (header, 1)
    assert reopened.get(stored.id) == stored


# Two instances on the same file


def test_second_instance_conflicts_on_a_record(vault_path: Path, track):
    first = track(SqliteRepository.create(vault_path))
    second = track(SqliteRepository.open(vault_path))
    record = category_record()

    first.upsert(record, 0)
    with pytest.raises(ConflictError):
        second.upsert(record, 0)
    assert second.get(record.id).version == 1


def test_second_instance_conflicts_on_the_header(
    vault_path: Path,
    track,
    header: VaultHeader,
    other_header: VaultHeader,
):
    first = track(SqliteRepository.create(vault_path))
    second = track(SqliteRepository.open(vault_path))

    first.put_header(header, 0)
    with pytest.raises(ConflictError):
        second.put_header(other_header, 0)
    assert second.get_header() == (header, 1)


def test_second_instance_sees_the_first_write(vault_path: Path, track):
    first = track(SqliteRepository.create(vault_path))
    second = track(SqliteRepository.open(vault_path))
    record = category_record()

    stored = first.upsert(record, 0)
    assert second.get(record.id) == stored
    with pytest.raises(NotFoundError):
        second.get(category_record().id)
