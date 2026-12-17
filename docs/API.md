# Web service API

The optional web service of My Secure Passwords stores an encrypted vault
for the desktop application. It is a small PHP 8.3 program (in
`src/my_secure_passwords_server/`) with a MySQL or MariaDB database. It is
**zero-knowledge**: it never receives the master password, the key that
protects the vault or any plain text. It keeps the header of the vault and
the records as opaque encrypted blobs (see [vault-format.md](vault-format.md)).

To install the service, read [INSTALL-SERVER.md](INSTALL-SERVER.md).

## Conventions

- **One endpoint per action**, always `POST`, with a JSON body and a JSON
  answer: `https://<host>/<path>/api/v1/<action>`. Any other method answers
  `405` with `Allow: POST`; an unknown action answers `404`.
- **HTTPS is required** (`403 https_required` otherwise), unless the
  administrator turned the requirement off for a development machine.
- **Authentication:** the access token of the vault goes in the HTTP header
  `X-MSP-Token`, never in the URL or the body. The token is 32 to 128
  characters from `A-Z a-z 0-9 _ -`; the application makes one with 256
  random bits. The service keeps only its SHA-256. The token does not
  replace the master password, which is still needed to open the vault.
- **Binary values** (header, blobs) are sent as standard Base64 strings.
- **Identifiers** are lowercase UUIDs
  (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), except the vault id, which is 32
  hexadecimal characters.
- **Optimistic concurrency:** every record and the header have a `version`
  number. A write carries `expected_version` (0 to create) and fails with
  `409 conflict` and `current_version` if somebody else changed it first.
- **Record types:** `1` category, `2` credential, `3` attachment (its parent
  is a credential), `4` saved report (no parent). `depth` is `0` or `1`.
  The service sees only `id`, `type`, `parent_id`, `depth`, `version` and
  `updated_at` in clear text; everything else is inside the blob.
- **Sizes:** a category or credential blob is limited by `max_blob_bytes`
  (65,536 bytes by default); attachment and report blobs by
  `max_attachment_bytes` (about 4 MB). A vault holds at most 3 attachments
  per credential. A page of records has at most 500 items.

## Errors

An error answers with the HTTP status and a body `{"error": "<code>", ...}`.

| Status | `error` | Meaning |
|---|---|---|
| 400 | `bad_request` | A field is missing or not valid (`message` says which). |
| 400 | `hierarchy` | The record would break the rules of the hierarchy (a category more than one level deep, a credential without a category, and so on). |
| 401 | `unauthorized` | The token is missing, wrong or revoked. |
| 401 | `invalid_invite` | The invite code is wrong, expired or already used. |
| 403 | `https_required` | The request did not use HTTPS. |
| 404 | `not_found` | The action or the record does not exist. |
| 405 | `method_not_allowed` | Use `POST`. |
| 409 | `conflict` | `expected_version` is stale; `current_version` is the real one. |
| 409 | `category_not_empty` | A category with records inside cannot be deleted. |
| 409 | `token_in_use` | The token hash already belongs to a vault. |
| 413 | `payload_too_large` | The blob is over the limit. |
| 429 | `rate_limited` | Too many requests or failed logins; wait `retry_after` seconds (also the `Retry-After` header). |

## Rate limits

The service limits requests per IP address (600 per minute), requests per
token (300 per minute) and failed logins per IP address (20 per 15
minutes). The values can be changed in the configuration file. The
counters are kept as SHA-256 buckets, not as readable addresses.

## Actions

### `vault.create`

Creates an empty vault. It needs no token, but needs an **invite code**
issued by the administrator (`bin/invite.php` or the page `new.php`); the
code is valid for 48 hours and works once.

Request:

```json
{ "invite": "<code of 16 to 128 characters>", "token_hash": "<64 hex: SHA-256 of the new token>" }
```

Answer: `{ "vault_id": "<32 hex>" }`. The application generates the token,
keeps it in the credential store of the operating system and sends only its
hash. Then it uploads the header with `vault.header.put`.

### `vault.header.get`

Request body: `{}`. Answer:

```json
{ "header": "<base64 of the 108-byte header>", "version": 3 }
```

The header holds the Argon2id parameters, the salt and the data key
encrypted by the key made from the master password. A new vault answers
version `0` and an empty header.

### `vault.header.put`

Replaces the header (for example when the master password changes).

```json
{ "header": "<base64>", "expected_version": 3 }
```

The header must be exactly 108 bytes and start with `MSPV`. Answer:
`{ "version": 4 }`.

### `records.list`

Lists records in order of identifier, with their blobs.

```json
{ "cursor": null, "limit": 200, "types": [1, 2], "parent_id": null }
```

All fields are optional. `limit` is 1 to 500; `types` filters by record
type; `parent_id` filters by parent. Answer:

```json
{
  "items": [
    { "id": "…", "type": 2, "parent_id": "…", "depth": 0,
      "version": 5, "updated_at": "2026-12-17T10:42:07.123456Z", "blob": "<base64>" }
  ],
  "next_cursor": "<id to send as cursor, or null at the end>"
}
```

A page is also cut at about 4 MB of data, so follow `next_cursor` until it
is `null`.

### `records.get`

```json
{ "id": "<uuid>" }
```

Answer: `{ "record": { …as in the list… } }`, or `404 not_found`.

### `records.put`

Creates or replaces a record.

```json
{
  "record": {
    "id": "<uuid>", "type": 2, "parent_id": "<uuid or null>",
    "depth": 0, "blob": "<base64 of the encrypted record>"
  },
  "expected_version": 0
}
```

Use `expected_version` `0` to create and the current version to replace.
Answer: `{ "record": { …the stored record, with its new version… } }`. The
blob is AES-256-GCM output whose authenticated data include the id, the
type and the parent, so a blob cannot be moved to another record without
being detected by the application.

### `records.delete`

```json
{ "id": "<uuid>", "expected_version": 5 }
```

Answer: `{ "ok": true }`. Deleting a category that still has records answers
`409 category_not_empty`. The desktop application moves items to its own
trash first (a flag inside the encrypted record) and deletes for good only
on request.

### `token.rotate`

Replaces the access token of the vault.

```json
{ "token_hash": "<64 hex: SHA-256 of the new token>" }
```

Answer: `{ "ok": true }`. The old token stops working at once.

### `vault.revoke`

Body `{}`. Revokes the vault: its token stops working. Answer
`{ "ok": true }`. Data are not erased.

## Calling it by hand

```sh
curl -sS https://example.com/msp/api/v1/vault.header.get \
  -H "X-MSP-Token: $MSP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Never paste a real token into a shared terminal, script or ticket.

## Compatibility

The API is version 1 (`/api/v1/`). New optional fields may be added to
answers and to the encrypted payloads without a version change; a change
that breaks old applications would use a new path (`/api/v2/`).
