"""Tests of the date that the vault keeps for the last password change.

The date is set when a password is created or changed, and left alone when
another field is edited. Credentials saved before the date existed have
none until their password changes.
"""

import dataclasses
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from my_secure_passwords.core import crypto
from my_secure_passwords.core.vault_format import KdfParams, RecordType
from my_secure_passwords.core.vault_service import (
    PAYLOAD_VERSION,
    VaultService,
)
from my_secure_passwords.models.entities import (
    Credential,
    EncryptedRecord,
    format_time,
    parse_time,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
OLD_STAMP = "2020-01-01T00:00:00+00:00"
FIRST = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"
SECOND = "Gh4#Lm9$Qw2!Zx7&Vb5^Nt8*Rp"


@pytest.fixture
def repository(vault_path: Path) -> SqliteRepository:
    """Yield an empty local vault file."""
    storage = SqliteRepository.create(vault_path)
    yield storage
    storage.close()


@pytest.fixture
def vault(repository: SqliteRepository, kdf: KdfParams) -> VaultService:
    """Return a new unlocked vault on the local file."""
    return VaultService.create(repository, PASSWORD, kdf)


def _new(
    vault: VaultService,
    category_id: uuid.UUID,
    password: str,
    stamp: str = "",
    name: str = "Mail",
) -> Credential:
    """Save a new credential, optionally with a date given by the test."""
    return vault.save_credential(
        Credential(
            id=uuid.uuid4(),
            category_id=category_id,
            name=name,
            icon="key-round",
            username="ana",
            password=password,
            password_changed_at=stamp,
        )
    )


def _stored(vault: VaultService, category_id: uuid.UUID, record_id: uuid.UUID):
    """Return the stored credential with the given id."""
    return next(
        item for item in vault.credentials(category_id) if item.id == record_id
    )


def _store_legacy(
    vault: VaultService,
    repository: SqliteRepository,
    category_id: uuid.UUID,
    password: str,
) -> uuid.UUID:
    """Store a credential the way it was written before the date existed."""
    record_id = uuid.uuid4()
    payload = {
        "v": PAYLOAD_VERSION,
        "name": "Legacy",
        "description": "",
        "url": "",
        "username": "ana",
        "password": password,
        "icon": "key-round",
    }
    blob = crypto.seal_record(
        vault._key(),
        vault._vault_id,
        RecordType.CREDENTIAL,
        record_id,
        category_id,
        payload,
    )
    repository.upsert(
        EncryptedRecord(
            record_id, RecordType.CREDENTIAL, category_id, 0, blob
        ),
        0,
    )
    return record_id


def test_new_password_is_dated_with_the_current_time(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    before = datetime.now(UTC) - timedelta(seconds=2)
    saved = _new(vault, category.id, FIRST)
    after = datetime.now(UTC) + timedelta(seconds=2)

    stamp = parse_time(saved.password_changed_at)
    assert stamp is not None
    assert before <= stamp <= after


def test_stored_date_is_kept_after_reopening(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST)
    reopened = VaultService.unlock(repository, PASSWORD)
    stored = _stored(reopened, category.id, saved.id)
    assert stored.password_changed_at == saved.password_changed_at


def test_date_given_for_a_new_password_is_kept(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST, stamp=OLD_STAMP)
    assert saved.password_changed_at == OLD_STAMP


def test_changing_the_password_dates_it_again(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST, stamp=OLD_STAMP)
    changed = vault.save_credential(
        dataclasses.replace(saved, password=SECOND)
    )
    stamp = parse_time(changed.password_changed_at)
    assert stamp is not None
    assert stamp > parse_time(OLD_STAMP)


def test_editing_another_field_keeps_the_date(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST, stamp=OLD_STAMP)
    edited = vault.save_credential(
        dataclasses.replace(saved, name="Work mail", url="https://m.example")
    )
    assert edited.password_changed_at == OLD_STAMP
    stored = _stored(vault, category.id, saved.id)
    assert stored.password_changed_at == OLD_STAMP
    assert stored.name == "Work mail"


def test_saving_the_same_password_again_keeps_the_date(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST, stamp=OLD_STAMP)
    again = vault.save_credential(dataclasses.replace(saved, description="x"))
    assert again.password_changed_at == OLD_STAMP


def test_legacy_credential_stays_undated_when_only_edited(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Old", "folder")
    record_id = _store_legacy(vault, repository, category.id, FIRST)
    legacy = _stored(vault, category.id, record_id)
    assert legacy.password_changed_at == ""

    edited = vault.save_credential(dataclasses.replace(legacy, name="Renamed"))
    assert edited.password_changed_at == ""
    assert _stored(vault, category.id, record_id).password_changed_at == ""


def test_legacy_credential_is_dated_when_its_password_changes(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Old", "folder")
    record_id = _store_legacy(vault, repository, category.id, FIRST)
    legacy = _stored(vault, category.id, record_id)

    changed = vault.save_credential(
        dataclasses.replace(legacy, password=SECOND)
    )
    assert parse_time(changed.password_changed_at) is not None


def test_empty_password_gets_no_date(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, "")
    assert saved.password_changed_at == ""


def test_duplicate_keeps_the_date_of_the_password(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST, stamp=OLD_STAMP)
    copy = vault.duplicate_credential(saved)
    assert copy.id != saved.id
    assert copy.password_changed_at == OLD_STAMP


def test_stamp_is_written_in_utc(vault: VaultService):
    category = vault.add_category("Mail", "mail")
    saved = _new(vault, category.id, FIRST)
    assert saved.password_changed_at.endswith("+00:00")
    assert format_time(parse_time(saved.password_changed_at)) == (
        saved.password_changed_at
    )
