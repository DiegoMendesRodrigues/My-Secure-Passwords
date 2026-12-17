"""Tests of the kind and fields of credentials in the vault service.

The records are read and written on the local vault file. The raw records
are sealed with the same key as the service, as an older version of the
program would have written them.
"""

import dataclasses
import uuid
from pathlib import Path

import pytest

from my_secure_passwords.core import crypto
from my_secure_passwords.core.errors import IntegrityError
from my_secure_passwords.core.vault_format import KdfParams, RecordType
from my_secure_passwords.core.vault_service import (
    PAYLOAD_VERSION,
    VaultService,
)
from my_secure_passwords.models.entities import EncryptedRecord
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"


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


def _store_raw(
    vault: VaultService,
    repository: SqliteRepository,
    category_id: uuid.UUID,
    payload: dict,
) -> uuid.UUID:
    """Store a credential record with the given payload, as is."""
    record_id = uuid.uuid4()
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


def _legacy_payload(**values: str) -> dict:
    """Return a payload as written before the structures existed."""
    payload = {
        "v": PAYLOAD_VERSION,
        "name": "Old",
        "description": "",
        "url": "https://old.example.com",
        "username": "ana",
        "password": "old-secret",
        "icon": "key-round",
    }
    payload.update(values)
    return payload


def test_card_round_trips_its_kind_and_fields(
    vault: VaultService, repository: SqliteRepository, kdf: KdfParams
):
    category = vault.add_category("Wallet", "wallet")
    saved = vault.add_credential(
        category.id,
        "Visa",
        "key-round",
        kind="card",
        fields={"holder": "Ana Souza", "number": "4111111111111111"},
    )
    assert saved.kind == "card"

    reopened = VaultService.unlock(repository, PASSWORD)
    [stored] = reopened.credentials(category.id)
    assert stored.kind == "card"
    assert stored.fields == {
        "holder": "Ana Souza",
        "number": "4111111111111111",
    }


def test_changed_kind_and_fields_are_saved(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Bank", "bank")
    saved = vault.add_credential(
        category.id, "Main", "key-round", kind="bank_pin"
    )
    changed = vault.save_credential(
        dataclasses.replace(saved, fields={"used_for": "ATM"})
    )
    reopened = VaultService.unlock(repository, PASSWORD)
    [stored] = reopened.credentials(category.id)
    assert stored.version == changed.version
    assert stored.kind == "bank_pin"
    assert stored.fields == {"used_for": "ATM"}


def test_credential_without_kind_opens_as_a_web_login(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Old", "folder")
    record_id = _store_raw(vault, repository, category.id, _legacy_payload())

    [stored] = vault.credentials(category.id)
    assert stored.id == record_id
    assert stored.kind == "web_login"
    assert stored.fields == {}
    assert stored.username == "ana"
    assert stored.password == "old-secret"


def test_empty_kind_in_a_stored_record_opens_as_a_web_login(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Old", "folder")
    _store_raw(vault, repository, category.id, _legacy_payload(kind=""))

    [stored] = vault.credentials(category.id)
    assert stored.kind == "web_login"


@pytest.mark.parametrize(
    "fields",
    [
        "holder=Ana",
        ["holder"],
        {"holder": 5},
        {"holder": None},
        {"holder": ["Ana"]},
    ],
    ids=["text", "list-of-keys", "number", "none", "list-value"],
)
def test_invalid_fields_are_reported_as_damaged(
    vault: VaultService, repository: SqliteRepository, fields
):
    category = vault.add_category("Bad", "folder")
    _store_raw(
        vault,
        repository,
        category.id,
        _legacy_payload(kind="card", fields=fields),
    )

    with pytest.raises(IntegrityError):
        vault.credentials(category.id)


def test_fields_of_text_are_read_back(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Good", "folder")
    _store_raw(
        vault,
        repository,
        category.id,
        _legacy_payload(kind="card", fields={"holder": "Ana"}),
    )

    [stored] = vault.credentials(category.id)
    assert stored.kind == "card"
    assert stored.fields == {"holder": "Ana"}


def test_duplicate_copies_kind_and_fields(vault: VaultService):
    category = vault.add_category("Wallet", "wallet")
    original = vault.add_credential(
        category.id,
        "Card",
        "key-round",
        kind="card",
        fields={"holder": "Ana", "number": "4111"},
    )
    copy = vault.duplicate_credential(original)

    assert copy.id != original.id
    assert copy.kind == "card"
    assert copy.fields == {"holder": "Ana", "number": "4111"}


def test_duplicate_does_not_share_the_fields_dict(vault: VaultService):
    category = vault.add_category("Wallet", "wallet")
    original = vault.add_credential(
        category.id, "Card", "key-round", kind="card", fields={"holder": "A"}
    )
    copy = vault.duplicate_credential(original)
    copy.fields["holder"] = "changed"
    assert original.fields == {"holder": "A"}


def test_unknown_kind_is_kept_as_written(
    vault: VaultService, repository: SqliteRepository
):
    category = vault.add_category("Future", "folder")
    _store_raw(
        vault,
        repository,
        category.id,
        _legacy_payload(kind="from_a_future_version"),
    )

    [stored] = vault.credentials(category.id)
    assert stored.kind == "from_a_future_version"
    assert stored.password == "old-secret"
