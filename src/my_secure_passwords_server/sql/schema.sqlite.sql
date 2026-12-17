-- SQLite schema, used by the automated tests. Production uses MySQL
-- (schema.mysql.sql); both hold the same columns.

CREATE TABLE IF NOT EXISTS vaults (
    id             TEXT NOT NULL PRIMARY KEY,
    token_hash     TEXT NOT NULL UNIQUE,
    header         BLOB NULL,
    header_version INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL,
    revoked_at     TEXT NULL
);

CREATE TABLE IF NOT EXISTS records (
    vault_id   TEXT NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    type       INTEGER NOT NULL,
    parent_id  TEXT NULL,
    depth      INTEGER NOT NULL,
    version    INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    blob_data  BLOB NOT NULL,
    PRIMARY KEY (vault_id, id)
);
CREATE INDEX IF NOT EXISTS ix_records_parent ON records (vault_id, parent_id);

CREATE TABLE IF NOT EXISTS invites (
    code_hash  TEXT NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at    TEXT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
    bucket       TEXT NOT NULL PRIMARY KEY,
    window_start INTEGER NOT NULL,
    hits         INTEGER NOT NULL
);

-- The password of the administrator, who issues invite codes. Only a hash.
CREATE TABLE IF NOT EXISTS admin (
    id            INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
