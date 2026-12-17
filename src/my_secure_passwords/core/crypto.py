"""Key derivation and authenticated encryption of the vault.

The master password derives a key-encryption key (KEK) with Argon2id. The
KEK wraps a random data-encryption key (DEK), which encrypts the records
with AES-256-GCM.

Python cannot reliably erase ``str`` or ``bytes`` objects from memory, so
callers should drop their references to keys as soon as the vault locks.
"""

import json
import os
import unicodedata
import uuid
from typing import Any

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from my_secure_passwords.core.errors import (
    IntegrityError,
    KdfParameterError,
    UnlockError,
)
from my_secure_passwords.core.vault_format import (
    BLOB_VERSION,
    DATA_KEY_ID,
    KEY_SIZE,
    NONCE_SIZE,
    SALT_SIZE,
    TAG_SIZE,
    KdfParams,
    RecordType,
    VaultHeader,
    dek_aad,
    record_aad,
)

ARGON2_VERSION = 0x13
_BLOB_PREFIX = bytes((BLOB_VERSION, DATA_KEY_ID))


def new_kdf_params(**overrides: int) -> KdfParams:
    """Return the default KDF parameters with a fresh random salt.

    Args:
        **overrides: ``memory_kib``, ``time_cost`` or ``parallelism``.
    """
    return KdfParams(salt=os.urandom(SALT_SIZE), **overrides)


def derive_kek(password: str, kdf: KdfParams) -> bytes:
    """Derive the key-encryption key from the master password.

    The password is normalized to NFC so that the same accented text typed
    on different systems produces the same key.
    """
    secret = unicodedata.normalize("NFC", password).encode("utf-8")
    try:
        return hash_secret_raw(
            secret=secret,
            salt=kdf.salt,
            time_cost=kdf.time_cost,
            memory_cost=kdf.memory_kib,
            parallelism=kdf.parallelism,
            hash_len=KEY_SIZE,
            type=Type.ID,
            version=ARGON2_VERSION,
        )
    except (HashingError, MemoryError):
        raise KdfParameterError(
            "not enough resources to derive the key"
        ) from None


def _encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return ``nonce || ciphertext || tag`` using a random nonce."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Reverse :func:`_encrypt`; raise ``InvalidTag`` on any change."""
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise InvalidTag
    return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], aad)


def _wrap_dek(
    vault_id: uuid.UUID, dek: bytes, password: str, kdf: KdfParams
) -> VaultHeader:
    """Build a header holding ``dek`` wrapped under ``password``."""
    if not password:
        raise ValueError("the master password must not be empty")
    if len(dek) != KEY_SIZE:
        raise ValueError(f"the data key must have {KEY_SIZE} bytes")
    kek = derive_kek(password, kdf)
    wrapped = _encrypt(kek, dek, dek_aad(vault_id, kdf))
    return VaultHeader(vault_id, kdf, wrapped)


def create_vault(
    password: str, kdf: KdfParams | None = None
) -> tuple[VaultHeader, bytes]:
    """Create the header and data key of a new vault.

    Returns:
        The header to be stored and the data key to be kept in memory.
    """
    dek = os.urandom(KEY_SIZE)
    header = _wrap_dek(uuid.uuid4(), dek, password, kdf or new_kdf_params())
    return header, dek


def unlock_vault(header: VaultHeader, password: str) -> bytes:
    """Return the data key of a vault.

    Raises:
        UnlockError: The password is wrong or the header was modified.
    """
    kek = derive_kek(password, header.kdf)
    aad = dek_aad(header.vault_id, header.kdf)
    try:
        return _decrypt(kek, header.wrapped_dek, aad)
    except InvalidTag:
        raise UnlockError("could not unlock the vault") from None


def change_password(
    header: VaultHeader,
    current_password: str,
    new_password: str,
    kdf: KdfParams | None = None,
) -> VaultHeader:
    """Wrap the same data key under a new password.

    Records do not have to be encrypted again. Without ``kdf`` the new
    header uses the default parameters and a fresh salt.

    Raises:
        UnlockError: The current password is wrong.
    """
    dek = unlock_vault(header, current_password)
    return _wrap_dek(
        header.vault_id, dek, new_password, kdf or new_kdf_params()
    )


def seal_record(
    dek: bytes,
    vault_id: uuid.UUID,
    record_type: RecordType,
    record_id: uuid.UUID,
    parent_id: uuid.UUID | None,
    payload: dict[str, Any],
) -> bytes:
    """Encrypt the payload of one record, bound to its place in the vault.

    The blob starts with the blob version and the data key identifier,
    both authenticated. Moving a record to another parent requires sealing
    it again.
    """
    plaintext = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    aad = record_aad(vault_id, record_type, record_id, parent_id)
    return _BLOB_PREFIX + _encrypt(dek, plaintext, aad + _BLOB_PREFIX)


def open_record(
    dek: bytes,
    vault_id: uuid.UUID,
    record_type: RecordType,
    record_id: uuid.UUID,
    parent_id: uuid.UUID | None,
    blob: bytes,
) -> dict[str, Any]:
    """Decrypt the payload of one record.

    Raises:
        IntegrityError: The blob or any of the values bound to it changed.
    """
    prefix, body = blob[:2], blob[2:]
    if prefix != _BLOB_PREFIX:
        raise IntegrityError(f"record {record_id} has an unknown format")
    try:
        # An unknown record type raises ValueError here.
        aad = record_aad(vault_id, record_type, record_id, parent_id)
        plaintext = _decrypt(dek, body, aad + prefix)
        payload = json.loads(plaintext.decode("utf-8"))
    except InvalidTag:
        raise IntegrityError(f"record {record_id} was modified") from None
    except ValueError:
        raise IntegrityError(f"record {record_id} is unreadable") from None
    if not isinstance(payload, dict):
        raise IntegrityError(f"record {record_id} is unreadable")
    return payload


BACKUP_KEY_INFO = b"MSP-BACKUP-v1"


def derive_backup_key(dek: bytes) -> bytes:
    """Derive from the data key the key that encrypts backups.

    It is separate from the data key, so a backup never reuses the key of
    the records inside it.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=BACKUP_KEY_INFO,
    ).derive(dek)


def encrypt_backup(dek: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return ``nonce || ciphertext || tag`` of a backup body."""
    return _encrypt(derive_backup_key(dek), plaintext, aad)


def decrypt_backup(dek: bytes, body: bytes, aad: bytes) -> bytes:
    """Decrypt a backup body.

    Raises:
        IntegrityError: The body or the authenticated data changed.
    """
    try:
        return _decrypt(derive_backup_key(dek), body, aad)
    except InvalidTag:
        raise IntegrityError("the backup was modified") from None
