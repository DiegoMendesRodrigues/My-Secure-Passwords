"""Tests of the trash and of the expiry time of credentials, in the core.

Most tests run on every storage from the ``repository`` fixture. The
backup test restores into a local file created in ``tmp_path``.
"""

import dataclasses
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from my_secure_passwords.core import crypto
from my_secure_passwords.core.credential_table import (
    COLUMNS,
    export_table,
    import_rows,
)
from my_secure_passwords.core.errors import (
    CategoryNotEmptyError,
    ConflictError,
    LockedError,
    ValidationError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import KdfParams, RecordType
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models import entities
from my_secure_passwords.models.entities import (
    Credential,
    EncryptedRecord,
    format_time,
    parse_time,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
IMPORT_FALLBACK = "Imported"


@pytest.fixture
def vault(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Return a new unlocked vault on every storage."""
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def target(tmp_path: Path) -> Iterator[SqliteRepository]:
    """Yield an empty local vault file where backups are restored."""
    storage = SqliteRepository.create(tmp_path / "restored.db")
    yield storage
    storage.close()


def _names(items) -> list[str]:
    return [item.name for item in items]


# Expiry: parsing and writing the time


def test_parse_time_of_empty_or_invalid_text_is_none():
    assert parse_time("") is None
    assert parse_time("tomorrow") is None
    assert parse_time("2030-13-40T00:00:00+00:00") is None


def test_parse_time_without_zone_is_utc():
    assert parse_time("2030-01-01T10:00:00") == datetime(
        2030, 1, 1, 10, tzinfo=UTC
    )


def test_parse_time_keeps_the_instant_of_an_aware_time():
    moment = parse_time("2030-01-01T12:00:00+02:00")
    assert moment == datetime(2030, 1, 1, 10, tzinfo=UTC)


def test_format_time_of_none_is_empty():
    assert format_time(None) == ""


def test_format_time_writes_utc_without_microseconds():
    moment = datetime(
        2030, 1, 1, 12, 0, 5, 123, tzinfo=timezone(timedelta(hours=-3))
    )
    assert format_time(moment) == "2030-01-01T15:00:05+00:00"


def test_format_time_of_a_naive_time_is_local_time():
    naive = datetime(2030, 6, 1, 12, 0)
    expected = naive.astimezone().astimezone(UTC).replace(microsecond=0)
    assert format_time(naive) == expected.isoformat()
    assert parse_time(format_time(naive)) == expected


# Expiry: the credential


def test_credential_without_expiry_never_expires():
    credential = Credential(uuid.uuid4(), uuid.uuid4(), "Main", "key")
    assert credential.expires_at == ""
    assert not credential.is_expired()
    assert not credential.is_expired(datetime(2999, 1, 1, tzinfo=UTC))


def test_is_expired_compares_with_the_given_time():
    credential = Credential(
        uuid.uuid4(),
        uuid.uuid4(),
        "Main",
        "key",
        expires_at="2030-01-01T00:00:00+00:00",
    )
    assert not credential.is_expired(datetime(2029, 12, 31, tzinfo=UTC))
    assert credential.is_expired(datetime(2030, 1, 1, tzinfo=UTC))
    assert credential.is_expired(datetime(2030, 1, 2, tzinfo=UTC))


def test_is_expired_compares_instants_across_zones():
    credential = Credential(
        uuid.uuid4(),
        uuid.uuid4(),
        "Main",
        "key",
        expires_at="2030-01-01T02:00:00+02:00",
    )
    assert credential.is_expired(datetime(2030, 1, 1, tzinfo=UTC))
    assert not credential.is_expired(
        datetime(2029, 12, 31, 23, 59, tzinfo=UTC)
    )


def test_is_expired_uses_the_clock_when_no_time_is_given(monkeypatch):
    frozen = datetime(2030, 5, 5, 12, 0, tzinfo=UTC)

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return frozen

    monkeypatch.setattr(entities, "datetime", FrozenDatetime)
    before = Credential(
        uuid.uuid4(),
        uuid.uuid4(),
        "Main",
        "key",
        expires_at="2030-05-06T00:00:00+00:00",
    )
    after = dataclasses.replace(before, expires_at="2030-05-04T00:00:00+00:00")
    assert not before.is_expired()
    assert after.is_expired()


def test_expiry_is_stored_and_read_back(
    vault: VaultService, repository: VaultRepository
):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key", password="pw")
    expires = "2030-01-02T03:04:00+00:00"

    changed = vault.save_credential(
        dataclasses.replace(credential, expires_at=expires)
    )

    assert changed.expires_at == expires
    reopened = VaultService.unlock(repository, PASSWORD)
    assert reopened.credentials(bank.id)[0].expires_at == expires


def test_new_credential_has_no_expiry_by_default(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    assert credential.expires_at == ""
    assert vault.credentials(bank.id)[0].expires_at == ""


@pytest.mark.parametrize(
    "text", ["tomorrow", "2030-13-40T00:00:00+00:00", "not a time"]
)
def test_invalid_expiry_is_refused(vault: VaultService, text: str):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    with pytest.raises(ValidationError):
        vault.save_credential(dataclasses.replace(credential, expires_at=text))
    assert vault.credentials(bank.id)[0].expires_at == ""


def test_duplicate_keeps_the_expiry(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    expires = "2031-02-03T04:05:00+00:00"
    vault.save_credential(dataclasses.replace(credential, expires_at=expires))
    original = vault.credentials(bank.id)[0]

    copy = vault.duplicate_credential(original)

    assert copy.id != original.id
    assert copy.expires_at == expires
    assert {item.expires_at for item in vault.credentials(bank.id)} == {
        expires
    }


def test_record_written_before_expiry_opens_with_empty_fields(
    vault: VaultService, repository: VaultRepository
):
    """Records from before the trash and expiry keys open with defaults."""
    header, _version = repository.get_header()
    dek = crypto.unlock_vault(header, PASSWORD)
    category_id = uuid.uuid4()
    credential_id = uuid.uuid4()
    category = {"v": 1, "name": "Old", "icon": "folder"}
    credential = {
        "v": 1,
        "name": "Old login",
        "description": "",
        "url": "https://old.example",
        "username": "ann",
        "password": "pw",
        "icon": "key-round",
    }
    repository.upsert(
        EncryptedRecord(
            category_id,
            RecordType.CATEGORY,
            None,
            0,
            crypto.seal_record(
                dek,
                header.vault_id,
                RecordType.CATEGORY,
                category_id,
                None,
                category,
            ),
        ),
        0,
    )
    repository.upsert(
        EncryptedRecord(
            credential_id,
            RecordType.CREDENTIAL,
            category_id,
            0,
            crypto.seal_record(
                dek,
                header.vault_id,
                RecordType.CREDENTIAL,
                credential_id,
                category_id,
                credential,
            ),
        ),
        0,
    )

    reopened = VaultService.unlock(repository, PASSWORD)
    (old,) = reopened.categories()
    (item,) = reopened.credentials(category_id)

    assert old.name == "Old"
    assert not old.deleted
    assert item.name == "Old login"
    assert item.expires_at == ""
    assert not item.deleted
    assert reopened.trash() == ([], [])


def test_expiry_must_be_text(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    with pytest.raises(ValidationError):
        vault.save_credential(dataclasses.replace(credential, expires_at=None))


# Trash: categories


def test_trashed_category_leaves_the_listing(vault: VaultService):
    vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")

    trashed = vault.trash_category(shop)

    assert trashed.deleted
    assert trashed.deleted_at
    assert _names(vault.categories()) == ["Bank"]
    assert _names(vault.categories(include_deleted=True)) == ["Bank", "Shop"]


def test_category_with_an_active_credential_cannot_be_trashed(
    vault: VaultService,
):
    bank = vault.add_category("Bank", "bank")
    vault.add_credential(bank.id, "Main", "key")
    with pytest.raises(CategoryNotEmptyError):
        vault.trash_category(bank)
    assert _names(vault.categories()) == ["Bank"]
    assert vault.trash() == ([], [])


def test_category_with_an_active_subcategory_cannot_be_trashed(
    vault: VaultService,
):
    bank = vault.add_category("Bank", "bank")
    vault.add_category("Cards", "credit-card", parent_id=bank.id)
    with pytest.raises(CategoryNotEmptyError):
        vault.trash_category(bank)
    assert _names(vault.categories()) == ["Bank", "Cards"]


def test_category_whose_content_is_all_trashed_can_be_trashed(
    vault: VaultService,
):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    vault.trash_credential(credential)

    assert not vault.has_children(bank.id)
    trashed = vault.trash_category(bank)

    assert trashed.deleted
    assert vault.categories() == []
    assert _names(vault.trash()[0]) == ["Bank"]


def test_has_children_ignores_trashed_items(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "credit-card", parent_id=bank.id)
    credential = vault.add_credential(bank.id, "Main", "key")
    assert vault.has_children(bank.id)

    vault.trash_credential(credential)
    assert vault.has_children(bank.id)  # the subcategory is still active

    vault.trash_category(cards)
    assert not vault.has_children(bank.id)


def test_restore_category_brings_it_back(vault: VaultService):
    shop = vault.add_category("Shop", "bag")
    trashed = vault.trash_category(shop)

    restored = vault.restore_category(trashed)

    assert not restored.deleted
    assert _names(vault.categories()) == ["Shop"]
    assert vault.trash() == ([], [])


def test_restoring_a_subcategory_restores_its_root(vault: VaultService):
    alpha = vault.add_category("Alpha", "folder")
    child = vault.add_category("Child", "folder", parent_id=alpha.id)
    trashed_child = vault.trash_category(child)
    trashed_alpha = vault.trash_category(alpha)
    assert vault.categories() == []

    vault.restore_category(trashed_child)

    assert trashed_alpha.deleted
    names = [item.name for item in vault.categories()]
    assert names == ["Alpha", "Child"]
    assert vault.trash() == ([], [])


def test_purge_category_deletes_what_is_inside(
    vault: VaultService, repository: VaultRepository
):
    alpha = vault.add_category("Alpha", "folder")
    child = vault.add_category("Child", "folder", parent_id=alpha.id)
    credential = vault.add_credential(child.id, "Main", "key")
    trashed_credential = vault.trash_credential(credential)
    trashed_child = vault.trash_category(child)
    trashed_alpha = vault.trash_category(alpha)
    assert trashed_credential.deleted

    vault.purge_category(trashed_alpha)

    assert vault.categories(include_deleted=True) == []
    assert vault.trash() == ([], [])
    assert list(repository.list_records()) == []
    assert trashed_child.deleted


def test_purge_refuses_a_category_with_active_credentials(
    vault: VaultService,
):
    bank = vault.add_category("Bank", "bank")
    vault.add_credential(bank.id, "Main", "key")
    with pytest.raises(CategoryNotEmptyError):
        vault.purge_category(bank)
    assert _names(vault.categories()) == ["Bank"]
    assert len(vault.credentials(bank.id)) == 1


def test_purge_refuses_a_category_with_active_subcategories(
    vault: VaultService,
):
    bank = vault.add_category("Bank", "bank")
    vault.add_category("Cards", "credit-card", parent_id=bank.id)
    with pytest.raises(CategoryNotEmptyError):
        vault.purge_category(bank)
    assert _names(vault.categories()) == ["Bank", "Cards"]


# Trash: credentials


def test_trashed_credential_leaves_its_category(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    vault.add_credential(bank.id, "Mail", "key")

    trashed = vault.trash_credential(credential)

    assert trashed.deleted
    assert _names(vault.credentials(bank.id)) == ["Mail"]
    assert _names(vault.credentials(bank.id, include_deleted=True)) == [
        "Mail",
        "Main",
    ]


def test_trash_lists_categories_then_credentials_in_order(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    vault.add_category("Shop", "bag")
    vault.add_category("Alpha", "folder")
    zeta = vault.add_credential(bank.id, "Zeta", "key")
    alpha = vault.add_credential(bank.id, "alpha", "key")
    vault.trash_credential(zeta)
    vault.trash_credential(alpha)
    vault.trash_category(
        next(c for c in vault.categories() if c.name == "Shop")
    )

    categories, credentials = vault.trash()

    assert _names(categories) == ["Shop"]
    assert _names(credentials) == ["alpha", "Zeta"]
    assert all(item.deleted for item in (*categories, *credentials))


def test_restore_credential_restores_its_category(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    trashed_credential = vault.trash_credential(credential)
    trashed_bank = vault.trash_category(bank)
    assert vault.categories() == []

    restored = vault.restore_credential(trashed_credential)

    assert not restored.deleted
    assert trashed_bank.deleted
    assert _names(vault.categories()) == ["Bank"]
    assert _names(vault.credentials(bank.id)) == ["Main"]
    assert vault.trash() == ([], [])


def test_restore_credential_keeps_its_fields(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(
        bank.id,
        "Main",
        "key",
        description="Checking",
        url="https://bank.example",
        username="ann",
        password="pw-123",
    )
    expires = "2031-01-01T00:00:00+00:00"
    vault.save_credential(dataclasses.replace(credential, expires_at=expires))
    trashed = vault.trash_credential(vault.credentials(bank.id)[0])

    vault.restore_credential(trashed)

    (restored,) = vault.credentials(bank.id)
    assert restored.description == "Checking"
    assert restored.url == "https://bank.example"
    assert restored.username == "ann"
    assert restored.password == "pw-123"
    assert restored.expires_at == expires


def test_empty_trash_deletes_everything_and_counts_it(
    vault: VaultService, repository: VaultRepository
):
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "credit-card", parent_id=bank.id)
    card = vault.add_credential(cards.id, "Visa", "key")
    login = vault.add_credential(bank.id, "Login", "key")
    vault.add_category("Shop", "bag")
    keep = vault.add_category("Keep", "star")
    vault.add_credential(keep.id, "Keep me", "key")
    vault.trash_credential(card)
    vault.trash_category(cards)
    vault.trash_credential(login)
    vault.trash_category(bank)
    vault.trash_category(
        next(c for c in vault.categories() if c.name == "Shop")
    )

    count = vault.empty_trash()

    # Two credentials, then Cards, Bank and Shop.
    assert count == 5
    assert vault.trash() == ([], [])
    assert _names(vault.categories()) == ["Keep"]
    assert _names(vault.credentials(keep.id)) == ["Keep me"]
    assert len(list(repository.list_records())) == 2


def test_empty_trash_of_an_empty_trash_is_zero(vault: VaultService):
    vault.add_category("Bank", "bank")
    assert vault.empty_trash() == 0
    assert _names(vault.categories()) == ["Bank"]


def test_trashed_items_survive_backup_and_restore(
    vault: VaultService, target: SqliteRepository
):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    vault.add_credential(bank.id, "Keep", "key", password="pw")
    gone = vault.add_credential(bank.id, "Gone", "key", password="pw")
    vault.trash_credential(gone)
    vault.trash_category(shop)
    trash_before = vault.trash()

    restored = VaultService.restore_backup(target, vault.backup(), PASSWORD)

    assert _names(restored.categories()) == ["Bank"]
    assert _names(restored.credentials(bank.id)) == ["Keep"]
    categories, credentials = restored.trash()
    assert [(item.name, item.deleted_at) for item in categories] == [
        (item.name, item.deleted_at) for item in trash_before[0]
    ]
    assert [(item.name, item.deleted_at) for item in credentials] == [
        (item.name, item.deleted_at) for item in trash_before[1]
    ]
    assert restored.check_integrity() > 0


def test_check_integrity_accepts_trashed_items(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    credential = vault.add_credential(bank.id, "Gone", "key")
    vault.trash_credential(credential)
    vault.trash_category(shop)

    # Every record counts, trashed categories and credentials included.
    assert vault.check_integrity() == 3


def test_stale_trash_request_conflicts(vault: VaultService):
    category = vault.add_category("Bank", "bank")
    vault.save_category(dataclasses.replace(category, name="Banks"))
    with pytest.raises(ConflictError):
        vault.trash_category(category)

    bank = vault.categories()[0]
    credential = vault.add_credential(bank.id, "Main", "key")
    vault.save_credential(dataclasses.replace(credential, name="Main 2"))
    with pytest.raises(ConflictError):
        vault.trash_credential(credential)


def test_restore_of_a_stale_trashed_credential_conflicts(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    credential = vault.add_credential(bank.id, "Main", "key")
    trashed = vault.trash_credential(credential)
    vault.save_credential(dataclasses.replace(trashed, name="Main 2"))
    with pytest.raises(ConflictError):
        vault.save_credential(trashed)


# Trash: locked vault


@pytest.fixture
def locked_trash(vault: VaultService):
    """Return every trash operation, after the vault is locked."""
    bank = vault.add_category("Bank", "bank")
    shop = vault.add_category("Shop", "bag")
    credential = vault.add_credential(bank.id, "Main", "key")
    trashed_credential = vault.trash_credential(credential)
    vault.lock()
    operations: dict[str, Callable[[], object]] = {
        "trash_category": lambda: vault.trash_category(shop),
        "restore_category": lambda: vault.restore_category(shop),
        "purge_category": lambda: vault.purge_category(shop),
        "trash_credential": lambda: vault.trash_credential(credential),
        "restore_credential": lambda: vault.restore_credential(
            trashed_credential
        ),
        "trash": vault.trash,
        "empty_trash": vault.empty_trash,
        "categories_with_trash": lambda: vault.categories(
            include_deleted=True
        ),
        "credentials_with_trash": lambda: vault.credentials(
            bank.id, include_deleted=True
        ),
    }
    return operations


@pytest.mark.parametrize(
    "operation",
    [
        "trash_category",
        "restore_category",
        "purge_category",
        "trash_credential",
        "restore_credential",
        "trash",
        "empty_trash",
        "categories_with_trash",
        "credentials_with_trash",
    ],
)
def test_locked_vault_refuses_trash_operations(operation: str, locked_trash):
    with pytest.raises(LockedError):
        locked_trash[operation]()


# Import and export and the trash


def test_import_adds_again_a_credential_that_is_in_the_trash(
    vault: VaultService,
):
    """Current behavior: the duplicate check ignores the trash.

    The check reads the active credentials only, so a row that matches a
    trashed credential is imported as a new active credential.
    """
    rows = [list(COLUMNS), ["Bank", "", "Site", "", "", "ann", "pw"]]
    first = import_rows(vault, rows, IMPORT_FALLBACK)
    assert first.credentials == 1
    bank = vault.categories()[0]
    (credential,) = vault.credentials(bank.id)
    vault.trash_credential(credential)

    second = import_rows(vault, rows, IMPORT_FALLBACK)

    assert second.credentials == 1
    assert _names(vault.credentials(bank.id)) == ["Site"]
    assert _names(vault.trash()[1]) == ["Site"]


def test_import_creates_a_category_named_like_a_trashed_one(
    vault: VaultService,
):
    """Current behavior: categories are found among the active ones."""
    bank = vault.add_category("Bank", "bank")
    vault.trash_category(bank)
    rows = [list(COLUMNS), ["Bank", "", "Site", "", "", "ann", "pw"]]

    report = import_rows(vault, rows, IMPORT_FALLBACK)

    assert report.credentials == 1
    assert _names(vault.categories()) == ["Bank"]
    assert len(vault.categories(include_deleted=True)) == 2


def test_export_leaves_out_the_trash(vault: VaultService):
    bank = vault.add_category("Bank", "bank")
    vault.add_credential(
        bank.id, "Keep", "key", username="ann", password="pw-keep"
    )
    gone = vault.add_credential(
        bank.id, "Gone", "key", username="ann", password="pw-gone"
    )
    vault.trash_credential(gone)

    table = export_table(vault)

    flat = [cell for row in table for cell in row]
    assert "Keep" in flat
    assert "Gone" not in flat
    assert "pw-gone" not in flat
