"""Tests of the saved reports: records of their own inside the vault.

The tests run on every storage from the ``repository`` fixture. Tests that
change the stored data raw use the local file, as the vault tests do.
"""

import sqlite3
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from my_secure_passwords.core import vault_service
from my_secure_passwords.core.errors import (
    HierarchyError,
    IntegrityError,
    ValidationError,
)
from my_secure_passwords.core.migration import copy_vault
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams, RecordType
from my_secure_passwords.core.vault_service import (
    MAX_REPORT_BLOB,
    VaultService,
)
from my_secure_passwords.models.entities import EncryptedRecord, Report
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
DATA = {"source": "haveibeenpwned", "checked": 2, "found": []}
REPORT = RecordType.REPORT


def tamper(path: Path, statement: str, *params: object) -> None:
    """Change the vault file with a plain sqlite3 connection."""
    connection = sqlite3.connect(path)
    try:
        connection.execute(statement, params)
        connection.commit()
    finally:
        connection.close()


@pytest.fixture
def vault(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Return a new unlocked vault on every storage."""
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def clock(monkeypatch) -> Iterator[list[str]]:
    """Give every saved report a later time, so the order is known."""
    stamps = [f"2026-12-17T10:00:{second:02d}+00:00" for second in range(60)]
    used: list[str] = []

    def tick() -> str:
        value = stamps[len(used)]
        used.append(value)
        return value

    monkeypatch.setattr(vault_service, "_now", tick)
    yield used


@pytest.fixture
def sqlite_vault(vault_path: Path, kdf: KdfParams):
    """Return an unlocked vault in a local file, with the file as well."""
    repository = SqliteRepository.create(vault_path)
    yield VaultService.create(repository, PASSWORD, kdf), repository
    repository.close()


# Saving, listing and deleting


def test_saved_report_keeps_its_kind_and_data(vault):
    report = vault.save_report("breach", DATA)

    assert isinstance(report, Report)
    assert isinstance(report.id, uuid.UUID)
    assert report.kind == "breach"
    assert report.data == DATA
    assert report.created_at


def test_saved_report_is_listed(vault):
    report = vault.save_report("breach", DATA)

    [listed] = vault.reports()
    assert listed.id == report.id
    assert listed.data == DATA


def test_reports_are_listed_newest_first(vault, clock):
    first = vault.save_report("breach", {"n": 1})
    second = vault.save_report("breach", {"n": 2})
    third = vault.save_report("breach", {"n": 3})

    assert [item.id for item in vault.reports()] == [
        third.id,
        second.id,
        first.id,
    ]


def test_reports_are_filtered_by_kind(vault):
    breach = vault.save_report("breach", DATA)
    other = vault.save_report("other", DATA)

    assert [item.id for item in vault.reports("breach")] == [breach.id]
    assert [item.id for item in vault.reports("other")] == [other.id]
    assert {item.id for item in vault.reports()} == {breach.id, other.id}
    assert vault.reports("missing") == []


def test_empty_kind_is_refused(vault):
    with pytest.raises(ValidationError):
        vault.save_report("", DATA)


def test_data_that_is_not_serialisable_is_refused(vault):
    with pytest.raises(ValidationError):
        vault.save_report("breach", {"value": object()})


def test_report_over_the_limit_is_refused(vault):
    with pytest.raises(ValidationError, match="too large"):
        vault.save_report("breach", {"text": "x" * MAX_REPORT_BLOB})


def test_report_well_under_the_limit_is_saved(vault):
    report = vault.save_report("breach", {"text": "x" * 4096})

    assert report.data == {"text": "x" * 4096}


def test_deleted_report_is_gone(vault):
    report = vault.save_report("breach", DATA)

    vault.delete_report(report)

    assert vault.reports() == []


def test_delete_leaves_the_other_reports(vault):
    keep = vault.save_report("breach", DATA)
    drop = vault.save_report("breach", DATA)

    vault.delete_report(drop)

    assert [item.id for item in vault.reports()] == [keep.id]


# Reports are not part of the categories and credentials


def test_reports_are_not_categories_or_credentials(vault):
    bank = vault.add_category("Bank", "bank")
    mail = vault.add_credential(bank.id, "Mail", "key-round", password="pw")
    report = vault.save_report("breach", DATA)

    category_ids = {item.id for item in vault.categories(include_deleted=True)}
    credential_ids = {item.id for item in vault.all_credentials()}
    in_category = {item.id for item in vault.credentials(bank.id)}
    trashed_categories, trashed_credentials = vault.trash()

    assert report.id not in category_ids
    assert report.id not in credential_ids
    assert report.id not in in_category
    assert trashed_categories == []
    assert trashed_credentials == []
    assert [item.id for item in vault.all_credentials()] == [mail.id]


def test_reports_are_not_emptied_with_the_trash(vault):
    report = vault.save_report("breach", DATA)
    bank = vault.add_category("Bank", "bank")
    vault.add_credential(bank.id, "Mail", "key-round", password="pw")

    vault.empty_trash()

    assert [item.id for item in vault.reports()] == [report.id]


def test_check_integrity_counts_and_opens_reports(vault):
    vault.add_category("Bank", "bank")
    bank = vault.categories()[0]
    vault.add_credential(bank.id, "Mail", "key-round", password="pw")
    vault.save_report("breach", DATA)

    assert vault.check_integrity() == 3


# Backup, restore and copy


def test_backup_restores_the_reports(vault, tmp_path: Path):
    report = vault.save_report("breach", DATA)
    data = vault.backup()
    target = SqliteRepository.create(tmp_path / "restored.db")
    try:
        restored = VaultService.restore_backup(target, data, PASSWORD)

        [item] = restored.reports("breach")
        assert item.id == report.id
        assert item.data == DATA
    finally:
        target.close()


def test_copy_to_a_local_file_keeps_the_reports(vault, repository, tmp_path):
    vault.save_report("breach", DATA)
    vault.save_report("breach", {"checked": 5, "found": []})
    target = SqliteRepository.create(tmp_path / "copy.db")
    try:
        copy_vault(repository, target)

        copied = VaultService.unlock(target, PASSWORD)
        assert sorted(item.data["checked"] for item in copied.reports()) == [
            2,
            5,
        ]
    finally:
        target.close()


def test_copy_to_the_service_keeps_the_reports(php_service, kdf, tmp_path):
    local = SqliteRepository.create(tmp_path / "local.msp")
    try:
        vault = VaultService.create(local, PASSWORD, kdf)
        report = vault.save_report("breach", DATA)
        remote = RemoteRepository.create(
            php_service.url, php_service.invite(), new_token()
        )
        try:
            assert copy_vault(local, remote) == 1

            moved = VaultService.unlock(remote, PASSWORD)
            [item] = moved.reports("breach")
            assert item.id == report.id
            assert item.data == DATA
        finally:
            remote.close()
    finally:
        local.close()


def test_reopened_vault_keeps_the_reports(vault_path, kdf):
    repository = SqliteRepository.create(vault_path)
    try:
        vault = VaultService.create(repository, PASSWORD, kdf)
        report = vault.save_report("breach", DATA)
    finally:
        repository.close()

    reopened = SqliteRepository.open(vault_path)
    try:
        again = VaultService.unlock(reopened, PASSWORD)
        assert [item.id for item in again.reports()] == [report.id]
        assert again.reports()[0].data == DATA
    finally:
        reopened.close()


# Local file: the storage refuses and the vault detects changes


def test_sqlite_refuses_a_report_with_a_parent(sqlite_vault):
    vault, repository = sqlite_vault
    bank = vault.add_category("Bank", "bank")
    report = vault.save_report("breach", DATA)
    stored = repository.get(report.id)

    with pytest.raises(HierarchyError):
        repository.upsert(
            EncryptedRecord(uuid.uuid4(), REPORT, bank.id, 0, stored.blob), 0
        )


def test_sqlite_refuses_a_report_with_depth_one(sqlite_vault):
    vault, repository = sqlite_vault
    report = vault.save_report("breach", DATA)
    stored = repository.get(report.id)

    with pytest.raises(HierarchyError):
        repository.upsert(
            EncryptedRecord(uuid.uuid4(), REPORT, None, 1, stored.blob), 0
        )


def test_changed_report_blob_is_detected(sqlite_vault, vault_path):
    vault, repository = sqlite_vault
    report = vault.save_report("breach", DATA)
    blob = bytearray(repository.get(report.id).blob)
    blob[-1] ^= 0x01

    tamper(
        vault_path,
        "UPDATE records SET blob = ? WHERE id = ?",
        bytes(blob),
        report.id.bytes,
    )

    with pytest.raises(IntegrityError):
        vault.reports()
    with pytest.raises(IntegrityError):
        vault.check_integrity()


def test_report_blob_moved_to_another_report_is_detected(
    sqlite_vault, vault_path
):
    vault, repository = sqlite_vault
    first = vault.save_report("breach", {"n": 1})
    second = vault.save_report("breach", {"n": 2})
    first_blob = repository.get(first.id).blob

    tamper(
        vault_path,
        "UPDATE records SET blob = ? WHERE id = ?",
        first_blob,
        second.id.bytes,
    )

    with pytest.raises(IntegrityError):
        vault.reports()


def test_report_changed_into_a_credential_is_detected(
    sqlite_vault, vault_path
):
    vault, repository = sqlite_vault
    report = vault.save_report("breach", DATA)

    tamper(
        vault_path,
        "UPDATE records SET type = ? WHERE id = ?",
        int(RecordType.CREDENTIAL),
        report.id.bytes,
    )

    with pytest.raises(IntegrityError):
        vault.all_credentials()


def test_report_moved_under_a_category_is_detected(sqlite_vault, vault_path):
    vault, repository = sqlite_vault
    bank = vault.add_category("Bank", "bank")
    report = vault.save_report("breach", DATA)

    tamper(
        vault_path,
        "UPDATE records SET parent_id = ? WHERE id = ?",
        bank.id.bytes,
        report.id.bytes,
    )

    with pytest.raises(IntegrityError):
        vault.reports()
