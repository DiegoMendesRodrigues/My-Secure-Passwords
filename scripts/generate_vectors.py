"""Generate the test vectors of vault format 1.

This script follows ``docs/vault-format.md`` using only the primitives, so
the vectors check the application code against an independent encoding.
All values are fixed and public: never reuse them in a real vault.

Run from the project root: ``python scripts/generate_vectors.py``.
"""

import json
import struct
import unicodedata
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OUTPUT = Path(__file__).parents[1] / "tests" / "vectors" / "vault_v1.json"


def main() -> None:
    """Write the vector file."""
    # Decomposed on purpose: implementations must normalize to NFC.
    password = "correct horse battery staple e\u0301"
    vault_id = bytes(range(0x00, 0x10))
    salt = bytes(range(0x10, 0x20))
    dek = bytes(range(0x20, 0x40))
    record_id = bytes(range(0x40, 0x50))
    parent_id = bytes(range(0x50, 0x60))
    dek_nonce = bytes(range(0x60, 0x6C))
    record_nonce = bytes(range(0x70, 0x7C))
    memory_kib, time_cost, parallelism = 65536, 3, 4

    kek = hash_secret_raw(
        secret=unicodedata.normalize("NFC", password).encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
        version=0x13,
    )
    kdf_fields = struct.pack(">BIIB", 1, memory_kib, time_cost, parallelism)
    version = struct.pack(">H", 1)
    key_aad = b"MSP-DEK\x01" + version + vault_id + kdf_fields + salt
    wrapped = dek_nonce + AESGCM(kek).encrypt(dek_nonce, dek, key_aad)
    header = (
        b"MSPV" + struct.pack(">H", 1) + vault_id + kdf_fields + salt + wrapped
    )

    def seal(nonce, kind, rid, parent, payload):
        plaintext = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        aad = (
            b"MSP-REC\x01"
            + vault_id
            + bytes([kind])
            + rid
            + bytes([parent is not None])
            + (parent or bytes(16))
        )
        prefix = bytes([1, 1])
        sealed = AESGCM(dek).encrypt(nonce, plaintext, aad + prefix)
        return {
            "type": kind,
            "id": rid.hex(),
            "parent_id": parent.hex() if parent else None,
            "payload": payload,
            "aad": aad.hex(),
            "blob": (prefix + nonce + sealed).hex(),
        }

    credential = {
        "v": 1,
        "name": "E-mail \u00e9",
        "description": "",
        "url": "https://example.com",
        "username": "user",
        "password": "=s3cret",
        "icon": "mail",
    }
    category = {"v": 1, "name": "Work", "icon": "folder"}

    vector = {
        "password": password,
        "kek": kek.hex(),
        "dek": dek.hex(),
        "header": header.hex(),
        "record": seal(record_nonce, 2, record_id, parent_id, credential),
        "root_category": seal(
            bytes(range(0x80, 0x8C)), 1, parent_id, None, category
        ),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
