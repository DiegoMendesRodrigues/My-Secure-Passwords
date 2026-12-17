"""Tests of ``copy_vault``, which moves a vault between two storages.

The copy goes between the local file and the web service in both
directions. The data is never decrypted, so the master password must open
the copy and every record must keep its id and its blob.
"""

import dataclasses
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    IntegrityError,
    NotFoundError,
)
from my_secure_passwords.core.migration import copy_vault
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams, RecordType
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import EncryptedRecord
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
OTHER_PASSWORD = "a different master password"

StorageFactory = Callable[[], VaultRepository]


class RecordingTarget:
    """Pass every call to a storage and remember the order of the writes."""

    def __init__(self, inner: VaultRepository) -> None:
        self.inner = inner
        self.writes: list[tuple[RecordType, int]] = []

    def get_header(self):
        return self.inner.get_header()

    def put_header(self, header, expected_version: int) -> int:
        return self.inner.put_header(header, expected_version)

    def list_records(self):
        return self.inner.list_records()

    def get(self, record_id):
        return self.inner.get(record_id)

    def upsert(self, record: EncryptedRecord, expected_version: int):
        self.writes.append((record.type, record.depth))
        return self.inner.upsert(record, expected_version)

    def delete(self, record_id, expected_version: int) -> None:
        self.inner.delete(record_id, expected_version)

    def close(self) -> None:
        self.inner.close()


class TamperingTarget(RecordingTarget):
    """A target that alters the first credential it receives."""

    def __init__(self, inner: VaultRepository) -> None:
        super().__init__(inner)
        self.altered = False

    def upsert(self, record: EncryptedRecord, expected_version: int):
        if record.type == RecordType.CREDENTIAL and not self.altered:
            self.altered = True
            blob = bytearray(record.blob)
            blob[-1] ^= 0x01
            record = dataclasses.replace(record, blob=bytes(blob))
        return super().upsert(record, expected_version)


@pytest.fixture
def make_local(tmp_path: Path) -> StorageFactory:
    """Return a factory of new empty local vault files."""
    counter = iter(range(1, 1000))

    def make() -> SqliteRepository:
        return SqliteRepository.create(tmp_path / f"copy-{next(counter)}.db")

    created: list[SqliteRepository] = []

    def tracked() -> SqliteRepository:
        storage = make()
        created.append(storage)
        return storage

    yield tracked
    for storage in created:
        storage.close()


@pytest.fixture
def make_remote(php_service) -> Iterator[StorageFactory]:
    """Return a factory of new empty vaults on the web service."""
    created: list[RemoteRepository] = []

    def make() -> RemoteRepository:
        storage = RemoteRepository.create(
            php_service.url, php_service.invite(), new_token()
        )
        created.append(storage)
        return storage

    yield make
    for storage in created:
        storage.close()


@pytest.fixture
def local(make_local: StorageFactory) -> VaultRepository:
    """Return an empty local vault file."""
    return make_local()


@pytest.fixture(params=["local", "remote"])
def make_target(
    request: pytest.FixtureRequest,
    make_local: StorageFactory,
    make_remote: StorageFactory,
) -> StorageFactory:
    """Return a factory of empty targets, on each kind of storage."""
    if request.param == "local":
        return make_local
    return make_remote


def populate(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Create a vault with root and sub categories and credentials."""
    vault = VaultService.create(repository, PASSWORD, kdf)
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "card", parent_id=bank.id)
    shop = vault.add_category("Shop", "bag")
    vault.add_credential(
        bank.id,
        "Main",
        "key",
        description="checking",
        url="https://bank.example",
        username="maria",
        password="pw-1",
    )
    vault.add_credential(cards.id, "Visa", "credit-card", password="pw-2")
    vault.add_credential(shop.id, "Store", "key", password="pw-3")
    return vault


def contents(vault: VaultService) -> list[tuple]:
    """Return every decrypted field of the vault, with the ids."""
    rows: list[tuple] = []
    for category in vault.categories():
        rows.append(
            (
                "category",
                category.id,
                category.name,
                category.icon,
                category.parent_id,
            )
        )
        for credential in vault.credentials(category.id):
            rows.append(
                (
                    "credential",
                    credential.id,
                    category.id,
                    credential.name,
                    credential.icon,
                    credential.description,
                    credential.url,
                    credential.username,
                    credential.password,
                )
            )
    return sorted(rows, key=repr)


def raw_records(repository: VaultRepository) -> list[tuple]:
    """Return every stored field of every record, blobs included."""
    return sorted(
        (
            (
                record.id,
                record.type,
                record.parent_id,
                record.depth,
                record.version,
                record.blob,
            )
            for record in repository.list_records()
        ),
        key=repr,
    )


def test_local_copy_on_the_service_keeps_password_and_data(
    local: VaultRepository, make_remote: StorageFactory, kdf: KdfParams
):
    source = populate(local, kdf)
    target = make_remote()

    assert copy_vault(local, target) == 6

    unlocked = VaultService.unlock(target, PASSWORD)
    assert contents(unlocked) == contents(source)


def test_copy_from_the_service_to_a_local_file_keeps_the_data(
    make_remote: StorageFactory, make_local: StorageFactory, kdf: KdfParams
):
    source_storage = make_remote()
    source = populate(source_storage, kdf)
    target = make_local()

    assert copy_vault(source_storage, target) == 6

    unlocked = VaultService.unlock(target, PASSWORD)
    assert contents(unlocked) == contents(source)


def test_copy_into_a_vault_that_exists_is_refused_unchanged(
    local: VaultRepository, make_target: StorageFactory, kdf: KdfParams
):
    populate(local, kdf)
    target = make_target()
    VaultService.create(target, OTHER_PASSWORD, kdf).add_category(
        "Existing", "bank"
    )
    header_before = target.get_header()
    records_before = raw_records(target)

    with pytest.raises(AlreadyExistsError):
        copy_vault(local, target)

    assert target.get_header() == header_before
    assert raw_records(target) == records_before
    assert VaultService.unlock(target, OTHER_PASSWORD) is not None


def test_copy_from_a_source_without_a_vault_is_not_found(
    local: VaultRepository, make_target: StorageFactory
):
    target = make_target()

    with pytest.raises(NotFoundError):
        copy_vault(local, target)

    with pytest.raises(NotFoundError):
        target.get_header()


def test_copy_detects_a_copy_that_differs_from_the_original(
    local: VaultRepository, make_target: StorageFactory, kdf: KdfParams
):
    populate(local, kdf)
    target = TamperingTarget(make_target())

    with pytest.raises(IntegrityError):
        copy_vault(local, target)
    assert target.altered


def test_records_are_copied_roots_then_subcategories_then_credentials(
    local: VaultRepository, make_remote: StorageFactory, kdf: KdfParams
):
    populate(local, kdf)
    target = RecordingTarget(make_remote())

    assert copy_vault(local, target) == 6

    assert len(target.writes) == 6
    assert target.writes[:3] == [(RecordType.CATEGORY, 0)] * 2 + [
        (RecordType.CATEGORY, 1)
    ]
    assert all(kind == RecordType.CREDENTIAL for kind, _ in target.writes[3:])


def test_empty_vault_is_copied_with_no_records(
    local: VaultRepository, make_target: StorageFactory, kdf: KdfParams
):
    VaultService.create(local, PASSWORD, kdf)
    target = make_target()

    assert copy_vault(local, target) == 0

    assert list(target.list_records()) == []
    assert VaultService.unlock(target, PASSWORD).categories() == []


def test_round_trip_keeps_every_id_and_blob(
    local: VaultRepository,
    make_remote: StorageFactory,
    make_local: StorageFactory,
    kdf: KdfParams,
):
    populate(local, kdf)
    service = make_remote()
    copy_vault(local, service)
    back = make_local()

    assert copy_vault(service, back) == 6

    assert back.get_header() == local.get_header()
    assert raw_records(back) == raw_records(local)
    assert contents(VaultService.unlock(back, PASSWORD)) == contents(
        VaultService.unlock(local, PASSWORD)
    )
