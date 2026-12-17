-- My Secure Passwords sync service: MySQL / MariaDB schema.
--
-- The service never sees the master password or any key. It stores the
-- vault header and the records as the opaque blobs the app produced; only
-- the id, type, parent, depth, version and update time are in clear text.

CREATE TABLE IF NOT EXISTS vaults (
    id             CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_hash     CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    header         VARBINARY(512) NULL,
    header_version INT UNSIGNED NOT NULL DEFAULT 0,
    created_at     DATETIME NOT NULL,
    revoked_at     DATETIME NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_vaults_token_hash (token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS records (
    vault_id   CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    id         CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    type       TINYINT UNSIGNED NOT NULL,
    parent_id  CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    depth      TINYINT UNSIGNED NOT NULL,
    version    INT UNSIGNED NOT NULL,
    updated_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
    blob_data  MEDIUMBLOB NOT NULL,
    PRIMARY KEY (vault_id, id),
    KEY ix_records_parent (vault_id, parent_id),
    CONSTRAINT fk_records_vault FOREIGN KEY (vault_id)
        REFERENCES vaults (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Single-use registration codes; only the SHA-256 of the code is stored.
CREATE TABLE IF NOT EXISTS invites (
    code_hash  CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at    DATETIME NULL,
    PRIMARY KEY (code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Counters of the rate limiter; the bucket is a SHA-256 of an IP or token.
CREATE TABLE IF NOT EXISTS rate_limits (
    bucket       CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    window_start INT UNSIGNED NOT NULL,
    hits         INT UNSIGNED NOT NULL,
    PRIMARY KEY (bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- The password of the administrator, who issues invite codes. Only a hash.
CREATE TABLE IF NOT EXISTS admin (
    id            TINYINT UNSIGNED NOT NULL,
    password_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    updated_at    DATETIME NOT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
