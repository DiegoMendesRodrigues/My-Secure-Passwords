"""Binary layout of the vault header and of the authenticated data.

The format is specified in ``docs/vault-format.md``. All integers are
big-endian and every field has a fixed size, so each encoding can be
parsed in only one way.
"""

import enum
import struct
import uuid
from dataclasses import dataclass

from my_secure_passwords.core.errors import (
    KdfParameterError,
    VaultFormatError,
)

MAGIC = b"MSPV"
FORMAT_VERSION = 1
KDF_ARGON2ID = 1
BLOB_VERSION = 1
DATA_KEY_ID = 1

# Attachments of a credential: how many, and how large each file may be.
MAX_ATTACHMENTS = 3
MAX_ATTACHMENT_BYTES = 3 * 1024 * 1024
# The encrypted record holds the file as base64 in JSON, plus its name.
MAX_ATTACHMENT_BLOB = 4 * 1024 * 1024 + 32 * 1024

SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
WRAPPED_DEK_SIZE = NONCE_SIZE + KEY_SIZE + TAG_SIZE

DEK_AAD_PREFIX = b"MSP-DEK\x01"
RECORD_AAD_PREFIX = b"MSP-REC\x01"

# The floor stops a tampered header or a hostile server from weakening the
# key derivation. The ceiling stops it from exhausting memory or CPU.
MIN_MEMORY_KIB = 64 * 1024
MAX_MEMORY_KIB = 512 * 1024
MIN_TIME_COST = 3
MAX_TIME_COST = 20
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16

_HEADER = struct.Struct(f">4sH16sBIIB{SALT_SIZE}s{WRAPPED_DEK_SIZE}s")
HEADER_SIZE = _HEADER.size


class RecordType(enum.IntEnum):
    """Kind of a stored record."""

    CATEGORY = 1
    CREDENTIAL = 2
    ATTACHMENT = 3
    REPORT = 4


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters stored in the vault header."""

    salt: bytes
    memory_kib: int = 256 * 1024
    time_cost: int = 10
    parallelism: int = 4

    def __post_init__(self) -> None:
        """Reject parameters outside the accepted range."""
        if len(self.salt) != SALT_SIZE:
            raise KdfParameterError(f"salt must have {SALT_SIZE} bytes")
        limits = (
            ("memory_kib", MIN_MEMORY_KIB, MAX_MEMORY_KIB),
            ("time_cost", MIN_TIME_COST, MAX_TIME_COST),
            ("parallelism", MIN_PARALLELISM, MAX_PARALLELISM),
        )
        for name, low, high in limits:
            value = getattr(self, name)
            if not low <= value <= high:
                raise KdfParameterError(
                    f"{name} must be between {low} and {high}"
                )


@dataclass(frozen=True)
class VaultHeader:
    """Public data needed to unlock a vault."""

    vault_id: uuid.UUID
    kdf: KdfParams
    wrapped_dek: bytes

    def __post_init__(self) -> None:
        """Reject a wrapped key of the wrong size."""
        if len(self.wrapped_dek) != WRAPPED_DEK_SIZE:
            raise VaultFormatError("wrapped key has the wrong size")

    def to_bytes(self) -> bytes:
        """Serialize the header."""
        return _HEADER.pack(
            MAGIC,
            FORMAT_VERSION,
            self.vault_id.bytes,
            KDF_ARGON2ID,
            self.kdf.memory_kib,
            self.kdf.time_cost,
            self.kdf.parallelism,
            self.kdf.salt,
            self.wrapped_dek,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "VaultHeader":
        """Parse a serialized header.

        Raises:
            VaultFormatError: The data is not a supported vault header.
            KdfParameterError: The parameters are outside the range.
        """
        # Magic and version come first so that a newer, longer header is
        # reported as unsupported instead of damaged.
        if data[:4] != MAGIC:
            raise VaultFormatError("not a vault header")
        version = int.from_bytes(data[4:6], "big")
        if version != FORMAT_VERSION:
            raise VaultFormatError(f"unsupported format version {version}")
        if len(data) != HEADER_SIZE:
            raise VaultFormatError("vault header has the wrong size")
        (
            _magic,
            _version,
            vault_id,
            kdf_id,
            memory_kib,
            time_cost,
            parallelism,
            salt,
            wrapped_dek,
        ) = _HEADER.unpack(data)
        if kdf_id != KDF_ARGON2ID:
            raise VaultFormatError(f"unsupported key derivation {kdf_id}")
        kdf = KdfParams(salt, memory_kib, time_cost, parallelism)
        return cls(uuid.UUID(bytes=vault_id), kdf, wrapped_dek)


def dek_aad(vault_id: uuid.UUID, kdf: KdfParams) -> bytes:
    """Return the authenticated data of the wrapped data key."""
    return (
        DEK_AAD_PREFIX
        + struct.pack(">H", FORMAT_VERSION)
        + vault_id.bytes
        + struct.pack(
            ">BIIB",
            KDF_ARGON2ID,
            kdf.memory_kib,
            kdf.time_cost,
            kdf.parallelism,
        )
        + kdf.salt
    )


def record_aad(
    vault_id: uuid.UUID,
    record_type: RecordType,
    record_id: uuid.UUID,
    parent_id: uuid.UUID | None,
) -> bytes:
    """Return the authenticated data of one record."""
    has_parent = parent_id is not None
    return (
        RECORD_AAD_PREFIX
        + vault_id.bytes
        + struct.pack(">B", RecordType(record_type))
        + record_id.bytes
        + struct.pack(">B", has_parent)
        + (parent_id.bytes if has_parent else bytes(16))
    )
