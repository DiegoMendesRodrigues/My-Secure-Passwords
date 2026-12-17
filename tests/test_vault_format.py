"""Tests for the binary layout of the vault header and its AAD.

The layout is specified in ``docs/vault-format.md``. The vector file
``tests/vectors/vault_v1.json`` fixes one complete example.
"""

import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from my_secure_passwords.core.errors import (
    IntegrityError,
    KdfParameterError,
    UnlockError,
    VaultError,
    VaultFormatError,
)
from my_secure_passwords.core.vault_format import (
    FORMAT_VERSION,
    HEADER_SIZE,
    KDF_ARGON2ID,
    KEY_SIZE,
    MAGIC,
    MAX_MEMORY_KIB,
    MAX_PARALLELISM,
    MAX_TIME_COST,
    MIN_MEMORY_KIB,
    MIN_PARALLELISM,
    MIN_TIME_COST,
    NONCE_SIZE,
    SALT_SIZE,
    TAG_SIZE,
    WRAPPED_DEK_SIZE,
    KdfParams,
    RecordType,
    VaultHeader,
    dek_aad,
    record_aad,
)

VECTOR_FILE = Path(__file__).parent / "vectors" / "vault_v1.json"
SALT = bytes(range(0x10, 0x20))
VAULT_ID = uuid.UUID(bytes=bytes(range(16)))
RECORD_ID = uuid.UUID(bytes=bytes(range(0x40, 0x50)))
PARENT_ID = uuid.UUID(bytes=bytes(range(0x50, 0x60)))
ZERO_UUID = uuid.UUID(int=0)


def load_vector() -> dict[str, Any]:
    """Return the shared test vector file."""
    with VECTOR_FILE.open(encoding="utf-8") as file:
        return json.load(file)


VECTOR = load_vector()
RAW_HEADER = bytes.fromhex(VECTOR["header"])


def patch(raw: bytes, offset: int, new: bytes) -> bytes:
    """Return ``raw`` with ``new`` written over the bytes at ``offset``."""
    return raw[:offset] + new + raw[offset + len(new) :]


@pytest.fixture(scope="module")
def vector_header() -> VaultHeader:
    """Return the header parsed from the test vector."""
    return VaultHeader.from_bytes(RAW_HEADER)


def test_format_constants_match_the_spec():
    """The constants match the numbers in ``docs/vault-format.md``."""
    assert MAGIC == b"MSPV"
    assert FORMAT_VERSION == 1
    assert KDF_ARGON2ID == 1
    assert HEADER_SIZE == 108
    assert WRAPPED_DEK_SIZE == 60
    assert (SALT_SIZE, KEY_SIZE, NONCE_SIZE, TAG_SIZE) == (16, 32, 12, 16)
    assert (MIN_MEMORY_KIB, MAX_MEMORY_KIB) == (65536, 524288)
    assert (MIN_TIME_COST, MAX_TIME_COST) == (3, 20)
    assert (MIN_PARALLELISM, MAX_PARALLELISM) == (1, 16)


def test_record_type_values_match_the_spec():
    """Categories are type 1 and credentials are type 2."""
    assert RecordType.CATEGORY == 1
    assert RecordType.CREDENTIAL == 2


def test_default_kdf_params_match_the_spec():
    """The defaults are 256 MiB, 10 iterations and 4 lanes."""
    kdf = KdfParams(salt=SALT)

    assert (kdf.memory_kib, kdf.time_cost, kdf.parallelism) == (
        262144,
        10,
        4,
    )


def test_vector_header_round_trips(vector_header):
    """Parsing the vector header and serializing it gives the same bytes."""
    assert len(RAW_HEADER) == HEADER_SIZE
    assert vector_header.to_bytes() == RAW_HEADER


def test_vector_header_fields(vector_header):
    """The vector header holds the expected identifier, KDF and wrap."""
    assert vector_header.vault_id == VAULT_ID
    assert vector_header.kdf == KdfParams(
        salt=SALT, memory_kib=65536, time_cost=3, parallelism=4
    )
    assert vector_header.wrapped_dek == RAW_HEADER[48:108]


def test_vector_dek_aad_matches_layout(vector_header):
    """The DEK AAD is the prefix, identifier, KDF fields and salt."""
    expected = (
        b"MSP-DEK\x01"
        + (1).to_bytes(2, "big")
        + VAULT_ID.bytes
        + bytes([1])
        + (65536).to_bytes(4, "big")
        + (3).to_bytes(4, "big")
        + bytes([4])
        + SALT
    )

    assert dek_aad(vector_header.vault_id, vector_header.kdf) == expected
    assert len(expected) == 52


def test_vector_record_aad(vector_header):
    """The record AAD of the vector matches the vector file."""
    record = VECTOR["record"]
    aad = record_aad(
        vector_header.vault_id,
        RecordType(record["type"]),
        uuid.UUID(record["id"]),
        uuid.UUID(record["parent_id"]),
    )

    assert aad == bytes.fromhex(record["aad"])
    assert len(aad) == 58


@pytest.mark.parametrize(
    ("record_type", "parent_id", "has_parent", "parent_bytes"),
    [
        pytest.param(
            RecordType.CATEGORY, None, 0, bytes(16), id="category-root"
        ),
        pytest.param(
            RecordType.CREDENTIAL,
            PARENT_ID,
            1,
            PARENT_ID.bytes,
            id="credential-child",
        ),
    ],
)
def test_record_aad_layout(record_type, parent_id, has_parent, parent_bytes):
    """Each field of the record AAD sits at the documented position."""
    expected = (
        b"MSP-REC\x01"
        + VAULT_ID.bytes
        + bytes([record_type])
        + RECORD_ID.bytes
        + bytes([has_parent])
        + parent_bytes
    )

    assert record_aad(VAULT_ID, record_type, RECORD_ID, parent_id) == expected
    assert len(expected) == 58


def test_null_parent_differs_from_zero_uuid():
    """A missing parent is encoded differently from an all-zero UUID."""
    without = record_aad(VAULT_ID, RecordType.CATEGORY, RECORD_ID, None)
    zeros = record_aad(VAULT_ID, RecordType.CATEGORY, RECORD_ID, ZERO_UUID)

    assert without != zeros


def test_record_aad_rejects_unknown_type():
    """Only the three documented record types can be encoded."""
    with pytest.raises(ValueError):
        record_aad(VAULT_ID, 4, RECORD_ID, None)


@pytest.mark.parametrize(
    ("memory_kib", "time_cost", "parallelism"),
    [
        pytest.param(
            MIN_MEMORY_KIB, MIN_TIME_COST, MIN_PARALLELISM, id="floor"
        ),
        pytest.param(
            MAX_MEMORY_KIB, MAX_TIME_COST, MAX_PARALLELISM, id="ceiling"
        ),
        pytest.param(
            MIN_MEMORY_KIB, MAX_TIME_COST, 1, id="low-memory-high-time"
        ),
        pytest.param(
            MAX_MEMORY_KIB, MIN_TIME_COST, 16, id="high-memory-low-time"
        ),
    ],
)
def test_kdf_params_accept_limits(memory_kib, time_cost, parallelism):
    """Values at the floor and at the ceiling are accepted."""
    kdf = KdfParams(
        salt=SALT,
        memory_kib=memory_kib,
        time_cost=time_cost,
        parallelism=parallelism,
    )

    assert kdf.memory_kib == memory_kib
    assert kdf.time_cost == time_cost
    assert kdf.parallelism == parallelism


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param("memory_kib", MIN_MEMORY_KIB - 1, id="memory-below"),
        pytest.param("memory_kib", MAX_MEMORY_KIB + 1, id="memory-above"),
        pytest.param("time_cost", MIN_TIME_COST - 1, id="time-below"),
        pytest.param("time_cost", MAX_TIME_COST + 1, id="time-above"),
        pytest.param("parallelism", MIN_PARALLELISM - 1, id="lanes-below"),
        pytest.param("parallelism", MAX_PARALLELISM + 1, id="lanes-above"),
    ],
)
def test_kdf_params_reject_values_outside_range(field, value):
    """Values beyond the floor or the ceiling raise before any derivation."""
    with pytest.raises(KdfParameterError):
        KdfParams(salt=SALT, **{field: value})


@pytest.mark.parametrize("size", [0, SALT_SIZE - 1, SALT_SIZE + 1, 32])
def test_kdf_params_reject_wrong_salt_size(size):
    """The salt must be exactly 16 bytes."""
    with pytest.raises(KdfParameterError):
        KdfParams(salt=bytes(size))


@pytest.mark.parametrize(
    "kdf",
    [
        pytest.param(
            KdfParams(salt=SALT, memory_kib=65536, time_cost=3), id="a"
        ),
        pytest.param(
            KdfParams(
                salt=bytes(16),
                memory_kib=524288,
                time_cost=20,
                parallelism=16,
            ),
            id="b",
        ),
    ],
)
def test_header_round_trips_for_each_kdf(kdf):
    """A header built from any valid KDF parameters parses back equal."""
    header = VaultHeader(VAULT_ID, kdf, bytes(WRAPPED_DEK_SIZE))

    assert VaultHeader.from_bytes(header.to_bytes()) == header


@pytest.mark.parametrize(
    "size",
    [0, WRAPPED_DEK_SIZE - 1, WRAPPED_DEK_SIZE + 1],
)
def test_wrapped_dek_with_wrong_size_is_rejected(size):
    """The wrapped key must be exactly 60 bytes."""
    with pytest.raises(VaultFormatError):
        VaultHeader(VAULT_ID, KdfParams(salt=SALT), bytes(size))


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty"),
        pytest.param(RAW_HEADER[:-1], id="truncated"),
        pytest.param(RAW_HEADER + b"\x00", id="extended"),
    ],
)
def test_header_with_wrong_size_is_rejected(data):
    """Only a header of exactly 108 bytes is parsed."""
    with pytest.raises(VaultFormatError):
        VaultHeader.from_bytes(data)


@pytest.mark.parametrize(
    ("offset", "new"),
    [
        pytest.param(0, b"XSPV", id="magic"),
        pytest.param(0, b"\x00\x00\x00\x00", id="magic-zero"),
        pytest.param(4, b"\x00\x02", id="version-2"),
        pytest.param(4, b"\x00\x00", id="version-0"),
        pytest.param(22, b"\x02", id="kdf-2"),
        pytest.param(22, b"\x00", id="kdf-0"),
    ],
)
def test_header_with_invalid_magic_version_or_kdf_is_rejected(offset, new):
    """Unknown magic, version or key derivation id raise a format error."""
    with pytest.raises(VaultFormatError):
        VaultHeader.from_bytes(patch(RAW_HEADER, offset, new))


@pytest.mark.parametrize(
    ("offset", "new"),
    [
        pytest.param(23, (MIN_MEMORY_KIB - 1).to_bytes(4, "big"), id="m-low"),
        pytest.param(23, (MAX_MEMORY_KIB + 1).to_bytes(4, "big"), id="m-high"),
        pytest.param(27, (MIN_TIME_COST - 1).to_bytes(4, "big"), id="t-low"),
        pytest.param(27, (MAX_TIME_COST + 1).to_bytes(4, "big"), id="t-high"),
        pytest.param(31, bytes([MIN_PARALLELISM - 1]), id="p-low"),
        pytest.param(31, bytes([MAX_PARALLELISM + 1]), id="p-high"),
    ],
)
def test_header_with_kdf_out_of_range_is_rejected(offset, new):
    """A header whose KDF parameters are out of range is not accepted."""
    with pytest.raises(KdfParameterError):
        VaultHeader.from_bytes(patch(RAW_HEADER, offset, new))


@pytest.mark.parametrize(
    "error",
    [VaultFormatError, KdfParameterError, UnlockError, IntegrityError],
)
def test_every_error_is_a_vault_error(error):
    """All vault errors share the ``VaultError`` base class."""
    assert issubclass(error, VaultError)
    assert issubclass(VaultError, Exception)


def test_newer_longer_header_is_reported_as_unsupported():
    """The version is checked before the size."""
    newer = RAW_HEADER[:4] + (2).to_bytes(2, "big") + RAW_HEADER[6:] + b"\0"

    with pytest.raises(VaultFormatError, match="unsupported format version"):
        VaultHeader.from_bytes(newer)
