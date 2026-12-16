"""Tests for the key derivation and authenticated encryption of a vault.

The tests use the reduced Argon2id cost in ``FAST_KDF`` so the suite runs
quickly. The production defaults are never used here.
"""

import dataclasses
import json
import unicodedata
import uuid
from pathlib import Path
from typing import Any

import pytest

from my_secure_passwords.core import crypto
from my_secure_passwords.core.errors import (
    IntegrityError,
    KdfParameterError,
    UnlockError,
)
from my_secure_passwords.core.vault_format import (
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    KdfParams,
    RecordType,
    VaultHeader,
)

VECTOR_FILE = Path(__file__).parent / "vectors" / "vault_v1.json"
PASSWORD = "correct horse battery staple"
FAST_KDF = {"memory_kib": 65536, "time_cost": 3}
ZERO_UUID = uuid.UUID(int=0)
PAYLOAD = {
    "v": 1,
    "name": "Banco Ação",
    "description": "Conta corrente é principal",
    "url": "https://example.com/login",
    "username": "maria",
    "password": "p@ss w0rd ✓",
    "icon": "bank",
}
PLAINTEXT_LENGTH = len(
    json.dumps(PAYLOAD, ensure_ascii=False, separators=(",", ":")).encode()
)
BLOB_LENGTH = 2 + NONCE_SIZE + PLAINTEXT_LENGTH + TAG_SIZE


def fast_kdf(**overrides: int) -> KdfParams:
    """Return KDF parameters with a fresh salt and the test cost."""
    return crypto.new_kdf_params(**{**FAST_KDF, **overrides})


def load_vector() -> dict[str, Any]:
    """Return the shared test vector file."""
    with VECTOR_FILE.open(encoding="utf-8") as file:
        return json.load(file)


def vector_header(vector: dict[str, Any]) -> VaultHeader:
    """Return the header stored in the vector."""
    return VaultHeader.from_bytes(bytes.fromhex(vector["header"]))


def flip(raw: bytes, offset: int) -> bytes:
    """Return ``raw`` with the lowest bit of one byte inverted."""
    data = bytearray(raw)
    data[offset] ^= 0x01
    return bytes(data)


def patch(raw: bytes, offset: int, new: bytes) -> bytes:
    """Return ``raw`` with ``new`` written over the bytes at ``offset``."""
    return raw[:offset] + new + raw[offset + len(new) :]


@dataclasses.dataclass(frozen=True)
class SealedVault:
    """A new vault with one credential record sealed under its key."""

    header: VaultHeader
    dek: bytes
    record_id: uuid.UUID
    parent_id: uuid.UUID
    blob: bytes


@pytest.fixture(scope="module")
def sealed() -> SealedVault:
    """Create a vault and seal one credential record in it."""
    header, dek = crypto.create_vault(PASSWORD, fast_kdf())
    record_id = uuid.uuid4()
    parent_id = uuid.uuid4()
    blob = crypto.seal_record(
        dek,
        header.vault_id,
        RecordType.CREDENTIAL,
        record_id,
        parent_id,
        PAYLOAD,
    )
    return SealedVault(header, dek, record_id, parent_id, blob)


def sealed_args(sealed: SealedVault) -> dict[str, Any]:
    """Return the keyword arguments that open the sealed record."""
    return {
        "dek": sealed.dek,
        "vault_id": sealed.header.vault_id,
        "record_type": RecordType.CREDENTIAL,
        "record_id": sealed.record_id,
        "parent_id": sealed.parent_id,
        "blob": sealed.blob,
    }


def test_vector_kek_is_derived_from_password():
    """The KEK of the vector is the Argon2id output of its password."""
    vector = load_vector()
    kdf = vector_header(vector).kdf

    kek = crypto.derive_kek(vector["password"], kdf)

    assert kek.hex() == vector["kek"]
    assert len(kek) == KEY_SIZE


def test_vector_dek_is_unwrapped():
    """The vector DEK comes out of the wrapped key under its password."""
    vector = load_vector()

    dek = crypto.unlock_vault(vector_header(vector), vector["password"])

    assert dek.hex() == vector["dek"]


def test_vector_record_opens():
    """The vector record decrypts to its payload."""
    vector = load_vector()
    record = vector["record"]

    payload = crypto.open_record(
        dek=bytes.fromhex(vector["dek"]),
        vault_id=vector_header(vector).vault_id,
        record_type=RecordType(record["type"]),
        record_id=uuid.UUID(record["id"]),
        parent_id=uuid.UUID(record["parent_id"]),
        blob=bytes.fromhex(record["blob"]),
    )

    assert payload == record["payload"]


def test_create_then_unlock_returns_the_same_key(sealed):
    """The data key created for a vault is the one unlocking it."""
    dek = crypto.unlock_vault(sealed.header, PASSWORD)

    assert dek == sealed.dek
    assert len(dek) == KEY_SIZE


@pytest.mark.parametrize(
    ("record_type", "parent_id"),
    [
        pytest.param(RecordType.CATEGORY, None, id="category-root"),
        pytest.param(RecordType.CATEGORY, uuid.uuid4(), id="category-child"),
        pytest.param(RecordType.CREDENTIAL, None, id="credential-root"),
        pytest.param(
            RecordType.CREDENTIAL, uuid.uuid4(), id="credential-child"
        ),
    ],
)
def test_record_round_trip(sealed, record_type, parent_id):
    """A sealed record opens to the same payload it was sealed from."""
    record_id = uuid.uuid4()
    blob = crypto.seal_record(
        sealed.dek,
        sealed.header.vault_id,
        record_type,
        record_id,
        parent_id,
        PAYLOAD,
    )

    opened = crypto.open_record(
        sealed.dek,
        sealed.header.vault_id,
        record_type,
        record_id,
        parent_id,
        blob,
    )

    assert opened == PAYLOAD


def test_sealed_blob_has_expected_length(sealed):
    """The blob is prefix, nonce, ciphertext and tag, without padding."""
    assert len(sealed.blob) == BLOB_LENGTH


@pytest.mark.parametrize(
    "password",
    [
        pytest.param("correct horse battery stapl", id="shorter"),
        pytest.param("Correct horse battery staple", id="case"),
        pytest.param("correct horse battery staple ", id="trailing-space"),
        pytest.param("", id="empty"),
    ],
)
def test_wrong_password_is_rejected(sealed, password):
    """A password other than the original does not unlock the vault."""
    with pytest.raises(UnlockError):
        crypto.unlock_vault(sealed.header, password)


def test_empty_password_is_rejected_when_creating():
    """A vault cannot be created with an empty master password."""
    with pytest.raises(ValueError, match="must not be empty"):
        crypto.create_vault("", fast_kdf())


def test_empty_new_password_is_rejected(sealed):
    """Changing to an empty master password is refused."""
    with pytest.raises(ValueError, match="must not be empty"):
        crypto.change_password(sealed.header, PASSWORD, "", fast_kdf())


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("café", id="cafe"),
        pytest.param("Ångström", id="angstrom"),
        pytest.param("été ça", id="phrase"),
    ],
)
def test_nfc_and_nfd_passwords_derive_the_same_kek(text):
    """The same text in NFC and NFD gives the same key-encryption key."""
    nfc = unicodedata.normalize("NFC", text)
    nfd = unicodedata.normalize("NFD", text)
    kdf = fast_kdf()

    assert nfc != nfd
    assert crypto.derive_kek(nfd, kdf) == crypto.derive_kek(nfc, kdf)


def test_vault_created_with_nfc_unlocks_with_nfd():
    """A password typed in NFD unlocks a vault created in NFC."""
    nfc = unicodedata.normalize("NFC", "São Paulo é")
    nfd = unicodedata.normalize("NFD", nfc)
    header, dek = crypto.create_vault(nfc, fast_kdf())

    assert crypto.unlock_vault(header, nfd) == dek


@pytest.mark.parametrize(
    ("offset", "new_value"),
    [
        pytest.param(23, (65537).to_bytes(4, "big"), id="memory_kib"),
        pytest.param(27, (4).to_bytes(4, "big"), id="time_cost"),
        pytest.param(31, (3).to_bytes(1, "big"), id="parallelism"),
    ],
)
def test_changed_kdf_parameter_fails_to_unlock(sealed, offset, new_value):
    """Changing a KDF field inside the accepted range breaks the unwrap."""
    raw = patch(sealed.header.to_bytes(), offset, new_value)
    header = VaultHeader.from_bytes(raw)

    with pytest.raises(UnlockError):
        crypto.unlock_vault(header, PASSWORD)


@pytest.mark.parametrize(
    "offset",
    [
        pytest.param(6, id="vault_id-first"),
        pytest.param(21, id="vault_id-last"),
        pytest.param(32, id="salt-first"),
        pytest.param(47, id="salt-last"),
        pytest.param(48, id="wrapped-nonce-first"),
        pytest.param(59, id="wrapped-nonce-last"),
        pytest.param(60, id="wrapped-ciphertext-first"),
        pytest.param(107, id="wrapped-tag-last"),
    ],
)
def test_tampered_header_byte_fails_to_unlock(sealed, offset):
    """Any single changed byte of the authenticated header is detected."""
    header = VaultHeader.from_bytes(flip(sealed.header.to_bytes(), offset))

    with pytest.raises(UnlockError):
        crypto.unlock_vault(header, PASSWORD)


def test_change_password_keeps_the_data_key_and_records(sealed):
    """The same key opens the records under the new password."""
    new_password = "a new passphrase"
    new_header = crypto.change_password(
        sealed.header, PASSWORD, new_password, fast_kdf()
    )

    assert crypto.unlock_vault(new_header, new_password) == sealed.dek
    assert crypto.open_record(**sealed_args(sealed)) == PAYLOAD


def test_old_password_does_not_unlock_the_new_header(sealed):
    """After the change, only the new password unwraps the key."""
    new_header = crypto.change_password(
        sealed.header, PASSWORD, "a new passphrase", fast_kdf()
    )

    with pytest.raises(UnlockError):
        crypto.unlock_vault(new_header, PASSWORD)


def test_old_header_still_unlocks_with_old_password(sealed):
    """The old header stays valid, as the format documents."""
    crypto.change_password(
        sealed.header, PASSWORD, "a new passphrase", fast_kdf()
    )

    assert crypto.unlock_vault(sealed.header, PASSWORD) == sealed.dek


def test_change_password_wraps_with_new_salt_and_same_vault(sealed):
    """The new header keeps the vault identifier but not the old salt."""
    new_header = crypto.change_password(
        sealed.header, PASSWORD, "a new passphrase", fast_kdf()
    )

    assert new_header.vault_id == sealed.header.vault_id
    assert new_header.kdf.salt != sealed.header.kdf.salt
    assert new_header.wrapped_dek != sealed.header.wrapped_dek


def test_change_password_rejects_wrong_current_password(sealed):
    """The current password must be correct before a change is made."""
    with pytest.raises(UnlockError):
        crypto.change_password(
            sealed.header, "wrong password", "new", fast_kdf()
        )


@pytest.mark.parametrize(
    ("change", "error"),
    [
        pytest.param(
            {"vault_id": uuid.uuid4()}, IntegrityError, id="vault_id"
        ),
        pytest.param(
            {"record_type": RecordType.CATEGORY}, IntegrityError, id="type"
        ),
        pytest.param({"record_id": uuid.uuid4()}, IntegrityError, id="id"),
        pytest.param(
            {"parent_id": uuid.uuid4()}, IntegrityError, id="parent_id"
        ),
        pytest.param({"parent_id": None}, IntegrityError, id="parent_id-null"),
    ],
)
def test_changed_binding_fails_to_open(sealed, change, error):
    """A record opens only with the identifiers it was sealed under."""
    args = sealed_args(sealed) | change

    with pytest.raises(error):
        crypto.open_record(**args)


@pytest.mark.parametrize(
    ("sealed_parent", "opened_parent"),
    [
        pytest.param(None, ZERO_UUID, id="sealed-null"),
        pytest.param(ZERO_UUID, None, id="opened-null"),
    ],
)
def test_null_parent_is_not_the_zero_uuid(
    sealed, sealed_parent, opened_parent
):
    """A null parent and an all-zero parent are not interchangeable."""
    blob = crypto.seal_record(
        sealed.dek,
        sealed.header.vault_id,
        RecordType.CREDENTIAL,
        sealed.record_id,
        sealed_parent,
        PAYLOAD,
    )
    args = sealed_args(sealed) | {"blob": blob, "parent_id": opened_parent}

    with pytest.raises(IntegrityError):
        crypto.open_record(**args)


@pytest.mark.parametrize("index", range(BLOB_LENGTH))
def test_any_blob_byte_change_is_detected(sealed, index):
    """Changing any one byte of the blob makes it fail to open."""
    args = sealed_args(sealed) | {"blob": flip(sealed.blob, index)}

    with pytest.raises(IntegrityError):
        crypto.open_record(**args)


@pytest.mark.parametrize(
    "length",
    [
        pytest.param(0, id="empty"),
        pytest.param(1, id="one-byte"),
        pytest.param(NONCE_SIZE, id="nonce-only"),
        pytest.param(NONCE_SIZE + TAG_SIZE - 1, id="below-minimum"),
        pytest.param(BLOB_LENGTH - TAG_SIZE, id="without-tag"),
        pytest.param(BLOB_LENGTH - 1, id="tag-cut"),
    ],
)
def test_truncated_blob_fails_to_open(sealed, length):
    """A blob shorter than the sealed one is refused."""
    args = sealed_args(sealed) | {"blob": sealed.blob[:length]}

    with pytest.raises(IntegrityError):
        crypto.open_record(**args)


def test_record_fails_with_another_data_key(sealed):
    """A record opened with the wrong data key raises an integrity error."""
    other_dek = bytes(KEY_SIZE)
    args = sealed_args(sealed) | {"dek": other_dek}

    with pytest.raises(IntegrityError):
        crypto.open_record(**args)


def test_each_record_write_uses_a_new_nonce(sealed):
    """Sealing the same payload twice gives two different blobs."""
    seal = [
        crypto.seal_record(
            sealed.dek,
            sealed.header.vault_id,
            RecordType.CREDENTIAL,
            sealed.record_id,
            sealed.parent_id,
            PAYLOAD,
        )
        for _ in range(2)
    ]

    assert seal[0][:NONCE_SIZE] != seal[1][:NONCE_SIZE]
    assert seal[0] != seal[1]


def test_each_vault_uses_a_new_salt_and_nonce():
    """Two new vaults never share a salt or a wrapping nonce."""
    first, _ = crypto.create_vault(PASSWORD, fast_kdf())
    second, _ = crypto.create_vault(PASSWORD, fast_kdf())

    assert first.kdf.salt != second.kdf.salt
    assert first.wrapped_dek[:NONCE_SIZE] != second.wrapped_dek[:NONCE_SIZE]


def test_vector_root_category_opens():
    """A record without a parent opens from the vector."""
    vector = load_vector()
    record = vector["root_category"]

    payload = crypto.open_record(
        dek=bytes.fromhex(vector["dek"]),
        vault_id=vector_header(vector).vault_id,
        record_type=RecordType(record["type"]),
        record_id=uuid.UUID(record["id"]),
        parent_id=None,
        blob=bytes.fromhex(record["blob"]),
    )

    assert payload == record["payload"]


@pytest.mark.parametrize(
    "offset",
    [pytest.param(0, id="blob-version"), pytest.param(1, id="key-id")],
)
def test_unknown_blob_prefix_is_rejected(sealed, offset):
    """A blob of another version or data key is not opened."""
    args = sealed_args(sealed) | {"blob": flip(sealed.blob, offset)}

    with pytest.raises(IntegrityError, match="unknown format"):
        crypto.open_record(**args)


def test_invalid_record_type_is_an_integrity_error(sealed):
    """A damaged type column does not leak a ValueError."""
    args = sealed_args(sealed) | {"record_type": 3}

    with pytest.raises(IntegrityError):
        crypto.open_record(**args)


def test_derivation_failure_is_a_parameter_error(monkeypatch):
    """Running out of memory surfaces as a vault error."""

    def fail(**_kwargs):
        raise MemoryError

    monkeypatch.setattr(crypto, "hash_secret_raw", fail)

    with pytest.raises(KdfParameterError):
        crypto.derive_kek(PASSWORD, fast_kdf())
