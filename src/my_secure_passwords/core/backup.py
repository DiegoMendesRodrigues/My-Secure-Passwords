"""Encrypted backup of a whole vault (``.mspbackup``).

The layout is in ``docs/vault-format.md``. The records stay encrypted as
they are stored; the list of them is compressed and encrypted again with a
key derived from the data key. Everything before the nonce is the
authenticated data, so the header cannot be swapped for another one.
"""

import base64
import json
import struct
import time
import uuid
import zlib
from collections.abc import Iterable
from dataclasses import dataclass

from my_secure_passwords.core import crypto
from my_secure_passwords.core.errors import (
    BackupFormatError,
    IntegrityError,
    VaultError,
)
from my_secure_passwords.core.vault_format import (
    HEADER_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    RecordType,
    VaultHeader,
)
from my_secure_passwords.models.entities import EncryptedRecord

MAGIC = b"MSPB"
BACKUP_VERSION = 1
FILE_EXTENSION = ".mspbackup"
# A personal vault is far smaller; the limit stops a crafted backup from
# exhausting the memory while it is being decompressed.
MAX_PLAINTEXT_SIZE = 1024 * 1024 * 1024

_PREFIX = struct.Struct(">4sH")
_CREATED_AT = struct.Struct(">Q")
_AAD_SIZE = _PREFIX.size + HEADER_SIZE + _CREATED_AT.size


@dataclass(frozen=True)
class BackupContents:
    """What an opened backup holds."""

    header: VaultHeader
    dek: bytes
    created_at: int
    records: list[EncryptedRecord]


def build_backup(
    header: VaultHeader,
    dek: bytes,
    records: Iterable[EncryptedRecord],
    created_at: int | None = None,
) -> bytes:
    """Return the bytes of a backup of the given records.

    Args:
        header: The vault header, which holds the wrapped data key.
        dek: The data key, to derive the key of the backup.
        records: The stored records, still encrypted.
        created_at: Unix time of the backup; now if omitted.
    """
    items = [
        {
            "id": str(record.id),
            "type": int(record.type),
            "parent_id": (
                None if record.parent_id is None else str(record.parent_id)
            ),
            "depth": record.depth,
            "blob": base64.b64encode(record.blob).decode("ascii"),
        }
        for record in records
    ]
    plaintext = zlib.compress(
        json.dumps(items, separators=(",", ":")).encode("utf-8"), 9
    )
    stamp = int(time.time()) if created_at is None else created_at
    aad = (
        _PREFIX.pack(MAGIC, BACKUP_VERSION)
        + header.to_bytes()
        + _CREATED_AT.pack(stamp)
    )
    return aad + crypto.encrypt_backup(dek, plaintext, aad)


def open_backup(data: bytes, password: str) -> BackupContents:
    """Check and decrypt a backup.

    Args:
        data: The content of the ``.mspbackup`` file.
        password: The master password in use when the backup was made.

    Raises:
        BackupFormatError: The data is not a supported backup.
        UnlockError: The password is wrong or the header was modified.
        IntegrityError: The backup was modified or is unreadable.
    """
    if len(data) < _AAD_SIZE + NONCE_SIZE + TAG_SIZE:
        raise BackupFormatError("the file is too short to be a backup")
    magic, version = _PREFIX.unpack_from(data)
    if magic != MAGIC:
        raise BackupFormatError("not an encrypted backup")
    if version != BACKUP_VERSION:
        raise BackupFormatError(f"unsupported backup version {version}")
    try:
        header = VaultHeader.from_bytes(
            data[_PREFIX.size : _PREFIX.size + HEADER_SIZE]
        )
    except VaultError as error:
        raise BackupFormatError(str(error)) from None
    (created_at,) = _CREATED_AT.unpack_from(data, _PREFIX.size + HEADER_SIZE)
    dek = crypto.unlock_vault(header, password)
    plaintext = crypto.decrypt_backup(dek, data[_AAD_SIZE:], data[:_AAD_SIZE])
    return BackupContents(header, dek, created_at, _parse(plaintext))


def _parse(compressed: bytes) -> list[EncryptedRecord]:
    """Decompress and read the list of records."""
    inflater = zlib.decompressobj()
    try:
        raw = inflater.decompress(compressed, MAX_PLAINTEXT_SIZE)
        if inflater.unconsumed_tail or not inflater.eof:
            raise IntegrityError("the backup is too large or damaged")
        items = json.loads(raw.decode("utf-8"))
        return [
            EncryptedRecord(
                id=uuid.UUID(item["id"]),
                type=RecordType(item["type"]),
                parent_id=(
                    None
                    if item["parent_id"] is None
                    else uuid.UUID(item["parent_id"])
                ),
                depth=int(item["depth"]),
                blob=base64.b64decode(item["blob"], validate=True),
            )
            for item in items
        ]
    except (zlib.error, ValueError, KeyError, TypeError, AttributeError):
        raise IntegrityError("the backup is unreadable") from None
