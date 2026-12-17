"""Tests for the business rules of ``VaultService``.

Most tests run on every storage from the ``repository`` fixture. Tests that
change the stored data without the application use the local SQLite file,
and the remote tests change it through the protocol, as a malicious server
would. Raw SQL is used only on the local file and on the service database.
"""

import dataclasses
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    CategoryNotEmptyError,
    ConflictError,
    HierarchyError,
    IntegrityError,
    LockedError,
    NotFoundError,
    UnlockError,
    ValidationError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import MAX_BLOB_SIZE, VaultService
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another horse battery staple"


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
    """Return a new unlocked vault."""
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def sqlite_repository(vault_path: Path) -> Iterator[SqliteRepository]:
    """Yield an empty local vault file, for the tests that edit it raw."""
    storage = SqliteRepository.create(vault_path)
    yield storage
    storage.close()


@pytest.fixture
def sqlite_vault(sqlite_repository: SqliteRepository, kdf: KdfParams):
    """Return a new unlocked vault on the local file."""
    return VaultService.create(sqlite_repository, PASSWORD, kdf)


@pytest.fixture
def remote_repository(php_service) -> Iterator[RemoteRepository]:
    """Yield an empty vault on the web service, with its own token."""
    storage = RemoteRepository.create(
        php_service.url, php_service.invite(), new_token()
    )
    yield storage
    storage.close()


@pytest.fixture
def remote_vault(remote_repository: RemoteRepository, kdf: KdfParams):
    """Return a new unlocked vault on the web service."""
    return VaultService.create(remote_repository, PASSWORD, kdf)


# Create and unlock


def test_create_returns_an_unlocked_empty_vault(
    repository: VaultRepository, kdf: KdfParams
):
    vault = VaultService.create(repository, PASSWORD, kdf)
    assert not vault.is_locked
    assert vault.categories() == []


def test_unlock_with_the_right_password(
    vault: VaultService, repository: VaultRepository
):
    vault.add_category("Bank", "bank")
    unlocked = VaultService.unlock(repository, PASSWORD)
    assert [category.name for category in unlocked.categories()] == ["Bank"]


def test_unlock_with_a_wrong_password(
    vault: VaultService, repository: VaultRepository
):
    with pytest.raises(UnlockError):
        VaultService.unlock(repository, "wrong password")


def test_unlock_of_an_empty_repository_raises_not_found(
    repository: VaultRepository,
):
    with pytest.raises(NotFoundError):
        VaultService.unlock(repository, PASSWORD)


def test_create_refuses_an_existing_vault(
    vault: VaultService, repository: VaultRepository, kdf: KdfParams
):
    with pytest.raises(AlreadyExistsError):
        VaultService.create(repository, NEW_PASSWORD, kdf)
    # The original password still opens the original vault.
    assert VaultService.unlock(repository, PASSWORD).categories() == []


# Create, read, update and delete


def test_category_crud(vault: VaultService):
    created = vault.add_category("Bank", "bank")
    assert created.version == 1
    assert created.updated_at is not None
    assert vault.categories() == [created]

    renamed = vault.save_category(dataclasses.replace(created, name="Banks"))
    assert renamed.version == 2
    assert [category.name for category in vault.categories()] == ["Banks"]

    vault.delete_category(renamed)
    assert vault.categories() == []


def test_credential_crud(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    created = vault.add_credential(
        category.id,
        "Main",
        "key",
        description="Checking account",
        url="https://bank.example/login",
        username="maria",
        password="first-secret",
    )
    assert vault.credentials(category.id) == [created]

    updated = vault.save_credential(
        dataclasses.replace(created, password="second-secret")
    )
    assert updated.version == 2
    assert vault.credentials(category.id)[0].password == "second-secret"

    vault.delete_credential(updated)
    assert vault.credentials(category.id) == []


def test_credentials_are_listed_only_for_their_category(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    vault.add_credential(bank.id, "Bank login", "key")
    vault.add_credential(shop.id, "Shop login", "key")

    assert [item.name for item in vault.credentials(bank.id)] == ["Bank login"]
    assert [item.name for item in vault.credentials(shop.id)] == ["Shop login"]


def test_stale_objects_are_rejected(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    vault.save_category(dataclasses.replace(category, name="Banks"))
    with pytest.raises(ConflictError):
        vault.save_category(dataclasses.replace(category, name="Other"))
    with pytest.raises(ConflictError):
        vault.delete_category(category)

    credential = vault.add_credential(category.id, "Main", "key")
    vault.save_credential(dataclasses.replace(credential, name="Main 2"))
    with pytest.raises(ConflictError):
        vault.delete_credential(credential)


# Ordering


def test_categories_ignore_case_and_accents(vault: VaultService):
    for name in ["Zebra", "ação", "Apple", "Ámbar", "banana"]:
        vault.add_category(name, "bank")

    assert [category.name for category in vault.categories()] == [
        "ação",
        "Ámbar",
        "Apple",
        "banana",
        "Zebra",
    ]


def test_credentials_ignore_case_and_accents(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    for name in ["Zebra", "ação", "Apple", "Ámbar", "banana"]:
        vault.add_credential(category.id, name, "key")

    assert [item.name for item in vault.credentials(category.id)] == [
        "ação",
        "Ámbar",
        "Apple",
        "banana",
        "Zebra",
    ]


# Moving


def test_move_subcategory_rewrites_its_record(
    vault: VaultService, repository: VaultRepository
):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    cards = vault.add_category("Cards", "card", parent_id=bank.id)
    before = repository.get(cards.id).blob

    moved = vault.save_category(dataclasses.replace(cards, parent_id=shop.id))

    assert moved.parent_id == shop.id
    assert repository.get(cards.id).parent_id == shop.id
    assert repository.get(cards.id).blob != before
    parents = {
        category.name: category.parent_id for category in vault.categories()
    }
    assert parents == {"Bank": None, "Shop": None, "Cards": shop.id}


def test_move_credential_rewrites_and_keeps_its_content(
    vault: VaultService, repository: VaultRepository
):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    credential = vault.add_credential(
        bank.id, "Main", "key", url="https://bank.example", password="pw-1"
    )
    before = repository.get(credential.id).blob

    moved = vault.save_credential(
        dataclasses.replace(credential, category_id=shop.id)
    )

    assert moved.category_id == shop.id
    assert repository.get(credential.id).parent_id == shop.id
    assert repository.get(credential.id).blob != before
    assert vault.credentials(bank.id) == []
    [readable] = vault.credentials(shop.id)
    assert readable.name == "Main"
    assert readable.url == "https://bank.example"
    assert readable.password == "pw-1"


def test_category_with_subcategory_cannot_become_one(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    vault.add_category("Cards", "card", parent_id=bank.id)

    with pytest.raises(HierarchyError):
        vault.save_category(dataclasses.replace(bank, parent_id=shop.id))


# Duplicating


def test_duplicate_category_copies_only_name_and_icon(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    vault.add_credential(bank.id, "Main", "key", password="pw")
    vault.add_category("Cards", "card", parent_id=bank.id)

    copy = vault.duplicate_category(bank)

    assert copy.id != bank.id
    assert copy.name == "Bank"
    assert copy.icon == "bank"
    assert copy.parent_id is None
    assert vault.credentials(copy.id) == []
    children = [
        category
        for category in vault.categories()
        if category.parent_id == copy.id
    ]
    assert children == []


def test_duplicate_subcategory_stays_in_its_parent(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "card", parent_id=bank.id)

    copy = vault.duplicate_category(cards)

    assert copy.parent_id == bank.id
    assert copy.name == "Cards"


def test_duplicate_credential_copies_every_field(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    original = vault.add_credential(
        category.id,
        "Main",
        "key",
        description="Checking",
        url="https://bank.example",
        username="maria",
        password="pw-1",
    )

    copy = vault.duplicate_credential(original)

    assert copy.id != original.id
    assert copy.version == 1
    assert copy.category_id == category.id
    assert (copy.name, copy.icon, copy.description) == (
        original.name,
        original.icon,
        original.description,
    )
    assert (copy.url, copy.username, copy.password) == (
        original.url,
        original.username,
        original.password,
    )
    assert len(vault.credentials(category.id)) == 2


# Deleting


def test_category_with_credential_cannot_be_deleted(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")

    with pytest.raises(CategoryNotEmptyError):
        vault.delete_category(bank)

    vault.delete_credential(credential)
    vault.delete_category(bank)
    assert vault.categories() == []


def test_category_with_subcategory_cannot_be_deleted(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "card", parent_id=bank.id)

    with pytest.raises(CategoryNotEmptyError):
        vault.delete_category(bank)

    vault.delete_category(cards)
    vault.delete_category(bank)
    assert vault.categories() == []


# Emptiness of categories


def test_new_category_has_no_children(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    assert vault.has_children(category.id) is False


def test_category_with_credential_has_children(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    vault.add_credential(category.id, "Mail", "mail")
    assert vault.has_children(category.id) is True


def test_category_with_subcategory_has_children(vault: VaultService):
    parent = vault.add_category("Bank", "bank")
    vault.add_category("Child", "bank", parent_id=parent.id)
    assert vault.has_children(parent.id) is True


def test_empty_subcategory_has_no_children(vault: VaultService):
    parent = vault.add_category("Bank", "bank")
    child = vault.add_category("Child", "bank", parent_id=parent.id)
    assert vault.has_children(child.id) is False


def test_children_of_other_categories_are_ignored(vault: VaultService):
    first = vault.add_category("First", "bank")
    second = vault.add_category("Second", "bank")
    vault.add_credential(second.id, "Mail", "mail")
    assert vault.has_children(first.id) is False
    assert vault.has_children(second.id) is True


def test_deleting_the_last_credential_empties_the_category(
    vault: VaultService,
):
    category = vault.add_category("Bank", "bank")
    credential = vault.add_credential(category.id, "Mail", "mail")
    vault.delete_credential(credential)
    assert vault.has_children(category.id) is False


def test_has_children_needs_an_unlocked_vault(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    vault.lock()
    with pytest.raises(LockedError):
        vault.has_children(category.id)


# Master password


def test_change_password_does_not_reencrypt_records(
    vault: VaultService,
    repository: VaultRepository,
    kdf: KdfParams,
):
    category = vault.add_category("Bank", "bank")
    vault.add_credential(category.id, "Main", "key", password="pw-1")
    blobs = {record.id: record.blob for record in repository.list_records()}

    vault.change_password(PASSWORD, NEW_PASSWORD, kdf)

    after = {record.id: record.blob for record in repository.list_records()}
    assert after == blobs
    with pytest.raises(UnlockError):
        VaultService.unlock(repository, PASSWORD)
    unlocked = VaultService.unlock(repository, NEW_PASSWORD)
    [credential] = unlocked.credentials(category.id)
    assert credential.password == "pw-1"


def test_change_password_needs_the_current_password(
    vault: VaultService,
    repository: VaultRepository,
    kdf: KdfParams,
):
    with pytest.raises(UnlockError):
        vault.change_password("wrong password", NEW_PASSWORD, kdf)
    assert VaultService.unlock(repository, PASSWORD).categories() == []


# Lock


@pytest.fixture
def locked_operations(vault: VaultService, kdf: KdfParams):
    """Return every operation of the service, after the vault is locked."""
    category = vault.add_category("Bank", "bank")
    credential = vault.add_credential(category.id, "Main", "key")
    vault.lock()
    return {
        "categories": vault.categories,
        "credentials": lambda: vault.credentials(category.id),
        "add_category": lambda: vault.add_category("Shop", "bag"),
        "save_category": lambda: vault.save_category(category),
        "duplicate_category": lambda: vault.duplicate_category(category),
        "delete_category": lambda: vault.delete_category(category),
        "add_credential": lambda: vault.add_credential(
            category.id, "Other", "key"
        ),
        "save_credential": lambda: vault.save_credential(credential),
        "duplicate_credential": lambda: vault.duplicate_credential(credential),
        "delete_credential": lambda: vault.delete_credential(credential),
        "change_password": lambda: vault.change_password(
            PASSWORD, NEW_PASSWORD, kdf
        ),
    }


@pytest.mark.parametrize(
    "operation",
    [
        "categories",
        "credentials",
        "add_category",
        "save_category",
        "duplicate_category",
        "delete_category",
        "add_credential",
        "save_credential",
        "duplicate_credential",
        "delete_credential",
        "change_password",
    ],
)
def test_locked_vault_refuses_every_operation(
    operation: str, locked_operations
):
    with pytest.raises(LockedError):
        locked_operations[operation]()


def test_lock_marks_the_vault_as_locked(vault: VaultService):
    vault.lock()
    assert vault.is_locked


# Validation


@pytest.mark.parametrize(
    ("name", "icon"),
    [("", "bank"), ("   ", "bank"), ("Bank", ""), ("Bank", " \t")],
)
def test_category_name_and_icon_are_required(
    vault: VaultService, name: str, icon: str
):
    with pytest.raises(ValidationError):
        vault.add_category(name, icon)
    assert vault.categories() == []


def test_credential_name_and_icon_are_required(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    with pytest.raises(ValidationError):
        vault.add_credential(category.id, "", "key")
    with pytest.raises(ValidationError):
        vault.add_credential(category.id, "Main", "")
    assert vault.credentials(category.id) == []


def test_non_text_fields_are_rejected(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    with pytest.raises(ValidationError):
        vault.add_category(123, "bank")
    with pytest.raises(ValidationError):
        vault.add_category("Bank", None)
    with pytest.raises(ValidationError):
        vault.add_credential(category.id, "Main", "key", url=b"https")
    assert vault.credentials(category.id) == []


def test_record_above_64_kib_is_rejected(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    with pytest.raises(ValidationError):
        vault.add_credential(
            category.id, "Big", "key", password="x" * MAX_BLOB_SIZE
        )
    assert vault.credentials(category.id) == []


def test_record_just_under_64_kib_is_accepted(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    stored = vault.add_credential(
        category.id, "Big", "key", password="x" * (MAX_BLOB_SIZE - 1000)
    )
    assert len(stored.password) == MAX_BLOB_SIZE - 1000


# Tampering with the database (local file, edited raw)


def test_tampered_blob_is_detected(
    sqlite_vault: VaultService,
    sqlite_repository: SqliteRepository,
    vault_path: Path,
):
    category = sqlite_vault.add_category("Bank", "bank")
    credential = sqlite_vault.add_credential(category.id, "Main", "key")
    blob = bytearray(sqlite_repository.get(credential.id).blob)
    blob[-1] ^= 0x01

    tamper(
        vault_path,
        "UPDATE records SET blob = ? WHERE id = ?",
        bytes(blob),
        credential.id.bytes,
    )

    with pytest.raises(IntegrityError):
        sqlite_vault.credentials(category.id)


def test_swapped_blobs_are_detected(
    sqlite_vault: VaultService,
    sqlite_repository: SqliteRepository,
    vault_path: Path,
):
    category = sqlite_vault.add_category("Bank", "bank")
    first = sqlite_vault.add_credential(
        category.id, "First", "key", password="a"
    )
    second = sqlite_vault.add_credential(
        category.id, "Second", "key", password="b"
    )
    first_blob = sqlite_repository.get(first.id).blob
    second_blob = sqlite_repository.get(second.id).blob

    tamper(
        vault_path,
        "UPDATE records SET blob = ? WHERE id = ?",
        second_blob,
        first.id.bytes,
    )
    tamper(
        vault_path,
        "UPDATE records SET blob = ? WHERE id = ?",
        first_blob,
        second.id.bytes,
    )

    with pytest.raises(IntegrityError):
        sqlite_vault.credentials(category.id)


def test_tampered_parent_is_detected(
    sqlite_vault: VaultService, vault_path: Path
):
    bank = sqlite_vault.add_category("Bank", "bank")
    shop = sqlite_vault.add_category("Shop", "bag")
    credential = sqlite_vault.add_credential(bank.id, "Main", "key")

    tamper(
        vault_path,
        "UPDATE records SET parent_id = ? WHERE id = ?",
        shop.id.bytes,
        credential.id.bytes,
    )

    with pytest.raises(IntegrityError):
        sqlite_vault.credentials(shop.id)
    assert sqlite_vault.credentials(bank.id) == []


def test_tampered_depth_is_detected(
    sqlite_vault: VaultService, vault_path: Path
):
    bank = sqlite_vault.add_category("Bank", "bank")

    tamper(
        vault_path,
        "UPDATE records SET depth = 1 WHERE id = ?",
        bank.id.bytes,
    )

    with pytest.raises(IntegrityError):
        sqlite_vault.categories()


# Tampering through the protocol (a malicious or faulty web service)


def test_remote_tampered_blob_is_detected(
    remote_vault: VaultService, remote_repository: RemoteRepository
):
    category = remote_vault.add_category("Bank", "bank")
    credential = remote_vault.add_credential(category.id, "Main", "key")
    stored = remote_repository.get(credential.id)
    blob = bytearray(stored.blob)
    blob[-1] ^= 0x01

    remote_repository.upsert(
        dataclasses.replace(stored, blob=bytes(blob)), stored.version
    )

    with pytest.raises(IntegrityError):
        remote_vault.credentials(category.id)


def test_remote_swapped_blobs_are_detected(
    remote_vault: VaultService, remote_repository: RemoteRepository
):
    category = remote_vault.add_category("Bank", "bank")
    first = remote_vault.add_credential(
        category.id, "First", "key", password="a"
    )
    second = remote_vault.add_credential(
        category.id, "Second", "key", password="b"
    )
    first_stored = remote_repository.get(first.id)
    second_stored = remote_repository.get(second.id)

    remote_repository.upsert(
        dataclasses.replace(first_stored, blob=second_stored.blob),
        first_stored.version,
    )
    remote_repository.upsert(
        dataclasses.replace(second_stored, blob=first_stored.blob),
        second_stored.version,
    )

    with pytest.raises(IntegrityError):
        remote_vault.credentials(category.id)


def test_remote_tampered_parent_is_detected(
    remote_vault: VaultService, remote_repository: RemoteRepository
):
    bank = remote_vault.add_category("Bank", "bank")
    shop = remote_vault.add_category("Shop", "bag")
    credential = remote_vault.add_credential(bank.id, "Main", "key")
    stored = remote_repository.get(credential.id)

    # The service accepts a credential moved to another category, but the
    # blob was sealed for the old parent, so it fails to open there.
    remote_repository.upsert(
        dataclasses.replace(stored, parent_id=shop.id), stored.version
    )

    with pytest.raises(IntegrityError):
        remote_vault.credentials(shop.id)
    assert remote_vault.credentials(bank.id) == []


def test_remote_wrong_depth_is_refused_by_the_service(
    remote_vault: VaultService, remote_repository: RemoteRepository
):
    bank = remote_vault.add_category("Bank", "bank")
    stored = remote_repository.get(bank.id)

    with pytest.raises(HierarchyError):
        remote_repository.upsert(
            dataclasses.replace(stored, depth=1), stored.version
        )
    assert remote_repository.get(bank.id) == stored
    assert [category.name for category in remote_vault.categories()] == [
        "Bank"
    ]


# Data at rest


def test_file_holds_no_plain_text(
    sqlite_vault: VaultService, vault_path: Path
):
    category = sqlite_vault.add_category("Banco Secreto Zeta", "bank")
    sqlite_vault.add_credential(
        category.id,
        "Conta Principal Ômega",
        "key",
        description="descricao-unica-xyz",
        url="https://site-secreto.example/login",
        username="usuario-unico-abc",
        password="Senha#Unica-987",
    )

    data = vault_path.read_bytes()

    assert data.startswith(b"SQLite format 3\x00")
    for text in [
        "Banco Secreto Zeta",
        "Conta Principal Ômega",
        "descricao-unica-xyz",
        "https://site-secreto.example/login",
        "usuario-unico-abc",
        "Senha#Unica-987",
    ]:
        assert text.encode("utf-8") not in data


def test_service_database_holds_no_plain_text(
    remote_vault: VaultService, php_service
):
    category = remote_vault.add_category("Remoto Secreto Kappa", "bank")
    remote_vault.add_credential(
        category.id,
        "Conta Remota Lambda",
        "key",
        description="descricao-remota-qwe",
        url="https://site-remoto.example/login",
        username="usuario-remoto-rty",
        password="Senha#Remota-654",
    )

    connection = sqlite3.connect(php_service.db_path)
    try:
        blobs = [
            bytes(row[0])
            for row in connection.execute("SELECT blob_data FROM records")
        ]
        stored_hashes = [
            row[0]
            for row in connection.execute("SELECT token_hash FROM vaults")
        ]
    finally:
        connection.close()
    data = php_service.db_path.read_bytes()

    assert blobs
    for text in [
        "Remoto Secreto Kappa",
        "Conta Remota Lambda",
        "descricao-remota-qwe",
        "https://site-remoto.example/login",
        "usuario-remoto-rty",
        "Senha#Remota-654",
    ]:
        assert text.encode("utf-8") not in data
        assert all(text.encode("utf-8") not in blob for blob in blobs)
    assert stored_hashes
    assert all(len(value) == 64 for value in stored_hashes)


def test_repr_hides_secrets(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    credential = vault.add_credential(
        category.id,
        "Main",
        "key",
        description="desc-hidden",
        url="https://url-hidden.example",
        username="user-hidden",
        password="pw-hidden-123",
    )

    text = repr(credential) + repr(vault) + str(credential)

    for secret in [
        "desc-hidden",
        "url-hidden",
        "user-hidden",
        "pw-hidden-123",
    ]:
        assert secret not in text
