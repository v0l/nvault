CREATE TABLE vaults (
    id          BLOB PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE keys (
    id          BLOB PRIMARY KEY,
    vault_id    BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    ncryptsec   TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE connections (
    id              BLOB PRIMARY KEY,
    vault_id        BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,
    provider_id     TEXT NOT NULL,
    access_token    TEXT,
    refresh_token   TEXT,
    token_expires_at INTEGER,
    display_name    TEXT,
    created_at      INTEGER NOT NULL,
    UNIQUE(provider, provider_id)
);

CREATE TABLE sessions (
    id          BLOB PRIMARY KEY,
    vault_id    BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
