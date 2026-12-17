"""Tests for the encrypted backup of a vault.

The backups are made from vaults created in ``tmp_path`` and restored
into a second repository, also created there. Tests that tamper with a
backup check the error raised for each changed byte.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from my_secure_passwords.core import backup, crypto
from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    BackupFormatError,
    IntegrityError,
    LockedError,
    NotFoundError,
    UnlockError,
    VaultError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import (
    HEADER_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    KdfParams,
    RecordType,
)
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another horse battery staple"

# A backup starts with "MSPB" and the version, then the vault header, the
# creation time, the nonce and the encrypted body.
PREFIX_SIZE = 6
CREATED_AT_OFFSET = PREFIX_SIZE + HEADER_SIZE
NONCE_OFFSET = CREATED_AT_OFFSET + 8
BODY_OFFSET = NONCE_OFFSET + NONCE_SIZE
# Offsets of the Argon2id fields inside the vault header of a backup.
KDF_ID_OFFSET = PREFIX_SIZE + 22
MEMORY_OFFSET = PREFIX_SIZE + 23
TIME_COST_OFFSET = PREFIX_SIZE + 27
PARALLELISM_OFFSET = PREFIX_SIZE + 31

TAMPERED_PLACES = [
    "magic",
    "version",
    "vault id",
    "kdf id",
    "memory",
    "salt",
    "wrapped key",
    "created at",
    "nonce",
    "body",
    "tag",
    "last byte",
]


def tamper_offsets(data: bytes) -> dict[str, int]:
    """Return the offset of each representative place of a backup."""
    return {
        "magic": 0,
        "version": 5,
        "vault id": PREFIX_SIZE + 6,
        "kdf id": KDF_ID_OFFSET,
        "memory": MEMORY_OFFSET,
        "salt": PREFIX_SIZE + 32,
        "wrapped key": PREFIX_SIZE + 48,
        "created at": CREATED_AT_OFFSET,
        "nonce": NONCE_OFFSET,
        "body": BODY_OFFSET,
        "tag": len(data) - TAG_SIZE,
        "last byte": len(data) - 1,
    }


def with_bytes(data: bytes, offset: int, value: bytes) -> bytes:
    """Return the backup with ``value`` written at ``offset``."""
    return data[:offset] + value + data[offset + len(value) :]


def snapshot(vault: VaultService) -> tuple[list, list]:
    """Return the categories and credentials of a vault, ids included."""
    categories = [
        (item.id, item.name, item.icon, item.parent_id)
        for item in vault.categories()
    ]
    credentials = [
        (
            item.id,
            item.category_id,
            item.name,
            item.icon,
            item.description,
            item.url,
            item.username,
            item.password,
        )
        for category in vault.categories()
        for item in vault.credentials(category.id)
    ]
    return categories, credentials


@pytest.fixture
def source(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Return an unlocked vault with roots, a subcategory and credentials."""
    vault = VaultService.create(repository, PASSWORD, kdf)
    bank = vault.add_category("Bank", "bank")
    cards = vault.add_category("Cards", "credit-card", bank.id)
    vault.add_category("Mail", "mail")
    vault.add_credential(
        bank.id,
        "Checking account",
        "key-round",
        description="Main account of the household",
        url="https://bank.example",
        username="alice.smith",
        password="p@ss'w0rd=1",
    )
    vault.add_credential(
        cards.id,
        "Travel card",
        "key-round",
        description='Quoted "text" and a new\nline',
        username="alice",
        password="4111 hostile, value; here",
    )
    return vault


@pytest.fixture
def target_repository(tmp_path: Path) -> Iterator[SqliteRepository]:
    """Yield an empty repository where backups are restored."""
    storage = SqliteRepository.create(tmp_path / "restored.db")
    yield storage
    storage.close()


# Round trip


def test_round_trip_restores_categories_and_credentials(
    source: VaultService, target_repository: SqliteRepository
):
    restored = VaultService.restore_backup(
        target_repository, source.backup(), PASSWORD
    )
    assert not restored.is_locked
    assert snapshot(restored) == snapshot(source)


def test_restored_vault_unlocks_with_the_same_password(
    source: VaultService, target_repository: SqliteRepository
):
    VaultService.restore_backup(target_repository, source.backup(), PASSWORD)
    unlocked = VaultService.unlock(target_repository, PASSWORD)
    assert snapshot(unlocked) == snapshot(source)


def test_empty_vault_round_trip(
    repository: VaultRepository,
    kdf: KdfParams,
    target_repository: SqliteRepository,
):
    empty = VaultService.create(repository, PASSWORD, kdf)
    restored = VaultService.restore_backup(
        target_repository, empty.backup(), PASSWORD
    )
    assert restored.categories() == []
    assert snapshot(restored) == ([], [])
    unlocked = VaultService.unlock(target_repository, PASSWORD)
    assert unlocked.categories() == []


def test_backup_of_a_locked_vault_is_refused(source: VaultService):
    source.lock()
    with pytest.raises(LockedError):
        source.backup()


def test_created_at_is_stored_in_the_backup(source: VaultService):
    data = source.backup()
    contents = backup.open_backup(data, PASSWORD)
    assert contents.created_at > 0
    stamped = backup.build_backup(
        contents.header, contents.dek, contents.records, 1234
    )
    assert backup.open_backup(stamped, PASSWORD).created_at == 1234


def test_restore_creates_roots_before_subcategories_and_credentials(
    source: VaultService,
    target_repository: SqliteRepository,
    monkeypatch: pytest.MonkeyPatch,
):
    contents = backup.open_backup(source.backup(), PASSWORD)
    reversed_records = list(reversed(contents.records))
    reversed_data = backup.build_backup(
        contents.header, contents.dek, reversed_records, contents.created_at
    )
    # The input must really be out of order, or the test proves nothing.
    input_keys = [
        (record.type == RecordType.CREDENTIAL, record.depth)
        for record in reversed_records
    ]
    assert input_keys != sorted(input_keys)

    order: list[tuple[bool, int]] = []
    original_upsert = target_repository.upsert

    def spy_upsert(record, expected_version):
        order.append((record.type == RecordType.CREDENTIAL, record.depth))
        return original_upsert(record, expected_version)

    monkeypatch.setattr(target_repository, "upsert", spy_upsert)
    restored = VaultService.restore_backup(
        target_repository, reversed_data, PASSWORD
    )
    assert len(order) == len(contents.records)
    assert order == sorted(order)
    assert snapshot(restored) == snapshot(source)


# Passwords


def test_wrong_password_raises_unlock_error(
    source: VaultService, target_repository: SqliteRepository
):
    data = source.backup()
    with pytest.raises(UnlockError):
        backup.open_backup(data, "wrong password")
    with pytest.raises(UnlockError):
        VaultService.restore_backup(target_repository, data, "wrong")
    # Nothing is written when the password is wrong.
    with pytest.raises(NotFoundError):
        target_repository.get_header()


def test_password_changed_after_backup_still_restores_with_old_one(
    source: VaultService,
    kdf: KdfParams,
    target_repository: SqliteRepository,
):
    data = source.backup()
    source.change_password(PASSWORD, NEW_PASSWORD, kdf)
    restored = VaultService.restore_backup(target_repository, data, PASSWORD)
    assert snapshot(restored) == snapshot(source)


def test_password_changed_after_backup_does_not_open_with_new_one(
    source: VaultService,
    kdf: KdfParams,
    target_repository: SqliteRepository,
):
    data = source.backup()
    source.change_password(PASSWORD, NEW_PASSWORD, kdf)
    with pytest.raises(UnlockError):
        VaultService.restore_backup(target_repository, data, NEW_PASSWORD)


# Tampering


@pytest.mark.parametrize("place", TAMPERED_PLACES)
def test_changed_byte_is_refused_with_a_vault_error(
    source: VaultService, place: str
):
    data = source.backup()
    offset = tamper_offsets(data)[place]
    changed = bytearray(data)
    changed[offset] ^= 0xFF
    with pytest.raises((BackupFormatError, UnlockError, IntegrityError)):
        backup.open_backup(bytes(changed), PASSWORD)


@pytest.mark.parametrize("place", TAMPERED_PLACES)
def test_changed_byte_never_raises_another_exception(
    source: VaultService, place: str
):
    data = source.backup()
    offset = tamper_offsets(data)[place]
    changed = bytearray(data)
    changed[offset] ^= 0x01
    try:
        backup.open_backup(bytes(changed), PASSWORD)
    except VaultError:
        pass
    else:
        pytest.fail(f"a changed {place} was accepted")


def test_truncated_backup_is_refused(source: VaultService):
    data = source.backup()
    with pytest.raises(IntegrityError):
        backup.open_backup(data[:-1], PASSWORD)
    with pytest.raises(BackupFormatError):
        backup.open_backup(data[: BODY_OFFSET - 1], PASSWORD)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"MSPB",
        b"MSPB\x00\x01",
        b"x" * 500,
        bytes(range(256)) * 2,
    ],
    ids=["empty", "magic only", "prefix only", "text", "binary"],
)
def test_empty_or_garbage_file_is_refused(
    data: bytes, target_repository: SqliteRepository
):
    with pytest.raises(BackupFormatError):
        backup.open_backup(data, PASSWORD)
    with pytest.raises(BackupFormatError):
        VaultService.restore_backup(target_repository, data, PASSWORD)


def test_unknown_backup_version_is_refused(source: VaultService):
    data = with_bytes(source.backup(), 4, b"\x00\x02")
    with pytest.raises(BackupFormatError, match="unsupported backup version"):
        backup.open_backup(data, PASSWORD)


@pytest.mark.parametrize(
    ("offset", "value"),
    [
        (MEMORY_OFFSET, (1).to_bytes(4, "big")),
        (MEMORY_OFFSET, (512 * 1024 + 1).to_bytes(4, "big")),
        (TIME_COST_OFFSET, (2).to_bytes(4, "big")),
        (TIME_COST_OFFSET, (21).to_bytes(4, "big")),
        (PARALLELISM_OFFSET, bytes([0])),
        (PARALLELISM_OFFSET, bytes([17])),
    ],
    ids=[
        "memory below",
        "memory above",
        "time below",
        "time above",
        "parallelism zero",
        "parallelism above",
    ],
)
def test_argon2_parameters_out_of_range_are_refused_before_derivation(
    source: VaultService,
    offset: int,
    value: bytes,
    monkeypatch: pytest.MonkeyPatch,
):
    def no_derivation(*_args: object) -> bytes:
        raise AssertionError("the key was derived from a bad header")

    monkeypatch.setattr(crypto, "derive_kek", no_derivation)
    data = with_bytes(source.backup(), offset, value)
    with pytest.raises(BackupFormatError):
        backup.open_backup(data, PASSWORD)


def test_body_that_inflates_past_the_limit_is_refused(
    source: VaultService,
    target_repository: SqliteRepository,
    monkeypatch: pytest.MonkeyPatch,
):
    data = source.backup()
    monkeypatch.setattr(backup, "MAX_PLAINTEXT_SIZE", 16)
    with pytest.raises(IntegrityError):
        VaultService.restore_backup(target_repository, data, PASSWORD)


# Storage


def test_backup_holds_no_clear_text(source: VaultService):
    data = source.backup()
    secrets = [
        "Checking account",
        "Main account of the household",
        "bank.example",
        "alice.smith",
        "p@ss'w0rd=1",
        "Travel card",
        "hostile, value; here",
        "Cards",
        "Mail",
    ]
    for secret in secrets:
        assert secret.encode("utf-8") not in data


def test_two_backups_of_the_same_vault_differ(source: VaultService):
    first = source.backup()
    second = source.backup()
    assert first != second
    assert (
        first[NONCE_OFFSET : NONCE_OFFSET + NONCE_SIZE]
        != second[NONCE_OFFSET : NONCE_OFFSET + NONCE_SIZE]
    )


def test_restore_into_repository_with_a_vault_raises_already_exists(
    source: VaultService,
    target_repository: SqliteRepository,
    kdf: KdfParams,
):
    VaultService.create(target_repository, "another password", kdf)
    with pytest.raises(AlreadyExistsError):
        VaultService.restore_backup(
            target_repository, source.backup(), PASSWORD
        )
