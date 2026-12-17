"""Copy a vault between two storages without encrypting it again."""

import hashlib

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    IntegrityError,
    NotFoundError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import RecordType, VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord


def _fingerprint(record: EncryptedRecord) -> tuple:
    """Everything the user's data depends on, with a hash of the blob."""
    return (
        record.id,
        record.type,
        record.parent_id,
        record.depth,
        hashlib.sha256(record.blob).hexdigest(),
    )


def _order(record: EncryptedRecord) -> tuple[bool, int]:
    """Roots first, then subcategories, then credentials."""
    return (record.type == RecordType.CREDENTIAL, record.depth)


def copy_vault(source: VaultRepository, target: VaultRepository) -> int:
    """Copy the header and every record of a vault into an empty storage.

    Nothing is decrypted: the header and the blobs go as they are, so the
    master password stays the same. The copy is read back and compared
    before the function returns.

    Returns:
        The number of records copied.

    Raises:
        AlreadyExistsError: The target already holds a vault.
        IntegrityError: The copy differs from the original.
    """
    try:
        target.get_header()
    except NotFoundError:
        pass
    else:
        raise AlreadyExistsError("the destination already holds a vault")
    header, _version = source.get_header()
    records = sorted(source.list_records(), key=_order)
    target.put_header(header, 0)
    for record in records:
        target.upsert(record, 0)
    _verify(header, records, target)
    return len(records)


def _verify(
    header: VaultHeader,
    records: list[EncryptedRecord],
    target: VaultRepository,
) -> None:
    """Read the target back and compare it with what was sent."""
    copied_header, _version = target.get_header()
    copied = sorted(_fingerprint(record) for record in target.list_records())
    expected = sorted(_fingerprint(record) for record in records)
    if copied_header != header or copied != expected:
        raise IntegrityError("the copy differs from the original vault")
