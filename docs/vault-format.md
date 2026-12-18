# Vault format, version 1

All integers are big-endian. Every field has a fixed size.

## Keys

```
master password --Argon2id--> KEK (32 bytes) --AES-256-GCM--> wraps DEK
DEK (32 random bytes)         --AES-256-GCM--> encrypts each record
```

The master password is normalized to Unicode NFC and encoded as UTF-8.
Argon2id uses version 0x13.

| Parameter | Default | Accepted range |
|---|---|---|
| Memory (`m_kib`) | 262144 (256 MiB) | 65536 to 524288 |
| Iterations (`t`) | 10 | 3 to 20 |
| Parallelism (`p`) | 4 | 1 to 16 |

Parameters outside the range are rejected before any derivation, so a
modified header or a hostile server cannot weaken the key or exhaust the
machine.

Changing the master password wraps the same DEK with a new salt. Records
stay untouched. A consequence is that someone who kept an old header and
knows the old password can still obtain the DEK.

## Header (108 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `magic`, the ASCII text `MSPV` |
| 4 | 2 | `format_version` = 1 |
| 6 | 16 | `vault_id`, a UUID (the application creates version 4) |
| 22 | 1 | `kdf_id` = 1 (Argon2id) |
| 23 | 4 | `m_kib` |
| 27 | 4 | `t` |
| 31 | 1 | `p` |
| 32 | 16 | `salt` |
| 48 | 60 | `wrapped_dek` = nonce (12), ciphertext (32), tag (16) |

Authenticated data of `wrapped_dek`:

```
"MSP-DEK" 0x01 | format_version (2) | vault_id (16) | kdf_id (1) | m_kib (4) | t (4) | p (1) | salt (16)
```

A wrong password and a modified header both fail at this step and cannot be
told apart.

## Records

`blob` = blob_version (1) | key_id (1) | nonce (12) | ciphertext | tag (16),
with a new random nonce on every write. Both `blob_version` and `key_id`
are 1. They allow a future change of algorithm or data key.

The plaintext is a UTF-8 JSON object without extra spaces:

- Category: `v`, `name`, `icon`.
- Credential: `v`, `name`, `description`, `url`, `username`, `password`,
  `icon`, and optionally `expires_at` and `deleted_at` (ISO 8601 UTC text,
  empty or absent when not set; `deleted_at` marks the trash), `kind` (the
  credential structure, such as `card`; absent means `web_login`) and
  `fields` (an object of texts with the fields of the structure that have no
  key of their own, such as `number` of a card; absent means none) and
  `password_changed_at` (ISO 8601 UTC text, the last change of the
  password; absent in credentials saved before it was kept), `sites` (extra
  host names, one per line, where the browser extension may offer the
  credential; absent means none) and `site_match` (`host` to compare the page
  with the exact host only; absent or empty means the same registrable
  domain). The
  structures and their fields are listed in `core/structures.py`; a reader
  that does not know a `kind` treats the credential as a web login and keeps
  the keys it does not know.
- Category: also the optional `deleted_at`.
- Report (saved leak check): `v`, `kind` (`breach`), `created_at` and `data`
  (`source`, `checked` and `found`: the id, name, user name, structure and
  count of each credential; never a password or a hash).
- Attachment: `v`, `name` (file name without a path) and `data` (the file as
  base64). At most 3 per credential and 3 MiB per file, so the record is
  limited to about 4 MiB.

`v` is the payload version, currently 1. A reader ignores the optional keys it
does not know, and a record that lacks them reads as empty.

Authenticated data (60 bytes: the 58 below followed by `blob_version` and
`key_id`):

```
"MSP-REC" 0x01 | vault_id (16) | type (1) | id (16) | has_parent (1) | parent_id (16)
```

- `type`: 1 = category, 2 = credential, 3 = attachment, 4 = report. The
  parent of an attachment is its credential (depth 0); a report has no
  parent (depth 0). The vault format number stays 1, but a reader that does
  not know types 3 and 4 cannot open a vault that has attachments or
  reports.
- `has_parent`: 0 or 1. When 0, `parent_id` is 16 zero bytes.

`depth` is the level of a category (0 for a root, 1 for a subcategory) and
is always 0 for a credential.

`depth` and `version` are stored in clear and are not authenticated. The
application checks `depth` against the decrypted hierarchy.

## Encrypted backup (`.mspbackup`)

```
"MSPB" | backup_version (2) | vault header (108) | created_at (8, Unix seconds)
       | nonce (12) | ciphertext | tag (16)
```

- Key: HKDF-SHA256 of the DEK, no salt, info `MSP-BACKUP-v1`, 32 bytes.
- Authenticated data: every byte before the nonce.
- Plaintext: the zlib-compressed JSON list of the records, still encrypted,
  with their clear fields. Each item has `id` and `parent_id` (UUID text or
  `null`), `type` (1 or 2), `depth` and `blob` (Base64 of the stored blob).
  `version` and `updated_at` are not saved; restored records start at
  version 1.
- Reading refuses plaintext above 512 MiB once decompressed.
- The header is checked like any vault header (including the Argon2id
  range) before the password is used.

Restoring asks for the master password in use when the backup was made,
even if the password changed later. It writes a new vault file with the
header of the backup and checks that every record decrypts and that the
category tree is sound.

## What the format does not protect

- A storage provider can return an older version of a record, or leave
  records out, without being detected.
- The number of records, their types, the hierarchy, approximate sizes and
  update times are visible to whoever holds the storage.

## Test vectors

`tests/vectors/vault_v1.json`, produced by `scripts/generate_vectors.py`.
