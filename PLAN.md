# NVAULT Implementation Plan

## Overview

Nostr zero-access encrypted key vault. Server stores NIP-49 `ncryptsec` strings
(never plaintext keys). Users authenticate via OAuth, decrypt client-side with a
vault passphrase.

## Key Decisions

- **Encryption**: NIP-49 `ncryptsec` (scrypt + XChaCha20-Poly1305, log_n=18) — no
  custom crypto on the server
- **Auth**: OAuth (Twitter/X, Google, GitHub, Apple)
- **Multi-key**: Multiple labeled ncryptsec per vault (identity, posting, bot, etc.)
- **SSO**: postMessage flow + drop-in window.nostr.js (NIP-07 compatible)
- **Server**: Rust (axum + SQLite)
- **SDK**: JS/TS (uses nostr-tools/nip49)

## Architecture

```
┌──────────────────┐         ┌──────────────────┐
│  Browser         │  HTTPS  │  Rust Server     │
│  (nostr-tools)   │◄───────►│  (axum+SQLite)   │
│                  │         │                  │
│ - NIP-49 encrypt │         │ - OAuth flows    │
│ - NIP-49 decrypt │         │ - Store ncryptsec│
│ - window.nostr   │         │ - Sessions       │
│ - postMessage    │         │                  │
└──────────────────┘         └──────────────────┘
```

## Phase 1: Spec + Rust Server

### Step 1: SPEC.md

Full NVAULT-01 protocol specification. Sections:

- Abstract, Terminology, Key Properties
- Cryptographic Specification (NIP-49 reference, log_n=18 default)
- Protocol Flows: Registration, Recovery, SSO (postMessage), window.nostr.js,
  Link Provider, Change Passphrase
- Server API: Auth, Vault, Connections, SSO endpoints
- Data Model: vaults, keys, connections, sessions tables
- OAuth Provider Configuration: Twitter, Google, GitHub, Apple
- Security Considerations
- Comparison with NIP-46

### Step 2: Cargo.toml

```toml
[package]
name = "nvault"
version = "0.1.0"
edition = "2024"

[dependencies]
axum = "0.8"
sqlx = { version = "0.8", features = ["runtime-tokio", "sqlite"] }
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tower-http = { version = "0.6", features = ["cors", "csrf", "cookie-parser"] }
reqwest = { version = "0.12", features = ["json"] }
sha2 = "0.10"
uuid = { version = "1", features = ["v4"] }
chrono = "0.4"
dotenvy = "0.15"
tracing = "0.1"
tracing-subscriber = "0.3"
```

### Step 3: migrations/001_init.sql

```sql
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
```

### Step 4: src/config.rs

Env-based config:

- `NVUALT_BIND` — server bind address (default `0.0.0.0:3000`)
- `NVAULT_DATABASE_URL` — SQLite path (default `nvault.db`)
- `NVAULT_SESSION_SECRET` — secret for session cookie signing
- `NVAULT_SERVER_KEY` — encryption key for OAuth tokens at rest
- `NVAULT_APP_URL` — base URL of the nvault app (for OAuth redirects)
- `NVAULT_TWITTER_CLIENT_ID` / `NVAULT_TWITTER_CLIENT_SECRET`
- `NVAULT_GOOGLE_CLIENT_ID` / `NVAULT_GOOGLE_CLIENT_SECRET`
- `NVAULT_GITHUB_CLIENT_ID` / `NVAULT_GITHUB_CLIENT_SECRET`
- `NVAULT_APPLE_CLIENT_ID` / `NVAULT_APPLE_CLIENT_SECRET` / `NVAULT_APPLE_TEAM_ID` / `NVAULT_APPLE_KEY_ID` / `NVAULT_APPLE_PRIVATE_KEY_PATH`

### Step 5: src/error.rs

Error types mapped to HTTP status codes:

- `Unauthorized` (401) — invalid or missing session
- `NotFound` (404) — vault/key/connection not found
- `BadRequest` (400) — invalid request body
- `Conflict` (409) — duplicate connection
- `OAuthError` (502) — OAuth provider error
- `Internal` (500) — unexpected errors

### Step 6: src/protocol.rs

JSON request/response types for all endpoints:

- `CreateKeyRequest` / `KeyResponse` / `KeyListResponse`
- `UpdateKeyRequest`
- `ConnectionResponse` / `ConnectionListResponse`
- `StatusResponse`
- `SsoParams`

### Step 7: src/storage.rs

SQLite queries using sqlx:

- Vault CRUD
- Keys CRUD (by vault_id, by id)
- Connections CRUD (by vault_id, by provider+provider_id)
- Sessions CRUD (by token_hash, cleanup expired)

### Step 8: src/session.rs

Session management:

- `create_session(vault_id, pool)` → session token + cookie
- `verify_session(token, pool)` → vault_id
- `destroy_session(token, pool)` → void
- Cookie: `__Host-nvault-session`, HTTP-only, Secure, SameSite=Strict, 7-day expiry
- Token stored as SHA-256 hash in DB

### Step 9: src/oauth.rs

OAuth flows for all 4 providers:

- `Provider` enum: Twitter, Google, GitHub, Apple
- `authorize_url(provider, config, state)` → redirect URL
- `exchange_code(provider, config, code)` → access_token, refresh_token, expires
- `fetch_user_info(provider, access_token)` → provider_id, display_name
- Twitter: OAuth 2.0 with PKCE
- Google: OAuth 2.0 with OpenID
- GitHub: OAuth 2.0
- Apple: OAuth 2.0 + JWT id_token

### Step 10: src/vault.rs

Business logic:

- `create_vault(pool)` → vault_id
- `find_vault_by_connection(provider, provider_id, pool)` → Option<vault_id>
- `add_key(vault_id, label, ncryptsec, pool)` → key_id
- `list_keys(vault_id, pool)` → Vec<KeyEntry>
- `update_key(vault_id, key_id, label, ncryptsec, pool)` → KeyEntry
- `delete_key(vault_id, key_id, pool)` → void
- `delete_vault(vault_id, pool)` → void (cascades)
- `link_connection(vault_id, provider, provider_id, tokens, pool)` → ConnectionEntry
- `list_connections(vault_id, pool)` → Vec<ConnectionEntry>
- `unlink_connection(vault_id, provider, provider_id, pool)` → void

### Step 11: src/server.rs

Axum route handlers:

- `GET /auth/{provider}` → 302 redirect to OAuth authorize URL
- `GET /auth/{provider}/callback` → exchange code, create/find vault, set session,
  redirect to app
- `POST /vault/keys` → add key entry
- `GET /vault/keys` → list key entries
- `PUT /vault/keys/{id}` → update key entry
- `DELETE /vault/keys/{id}` → delete key entry
- `DELETE /vault` → delete entire vault
- `GET /connections` → list connections
- `POST /connections/{provider}` → initiate linking new provider
- `DELETE /connections/{provider}/{provider_id}` → unlink connection
- `GET /sso` → serve SSO entry page

### Step 12: src/main.rs

Server bootstrap:

- Load .env via dotenvy
- Init config
- Init SQLite pool + run migrations
- Build Axum router with all routes
- Add CORS, CSRF, cookie-parser middleware
- Bind and serve

### Step 13: Build + verify

`cargo build` to verify compilation.

## Phase 2: JS/TS SDK (deferred)

- `@nvault/sdk` package
- `client.ts` — HTTP API client
- `nip49.ts` — thin wrapper over nostr-tools/nip49
- `vault.ts` — high-level register, recover, listKeys flows
- `sso.ts` — popup + postMessage flow
- `index.ts` — public API exports

## Phase 3: window.nostr.js (deferred)

- Drop-in `<script>` that injects NIP-07 `window.nostr` interface
- Popup auth flow, caches nsec in memory
- Floating button UI
- Supports: getPublicKey, signEvent, getRelays, nip04, nip44

## Phase 4: Integration tests (deferred)

- E2E: register → recover → verify nsec matches
- Multi-key: add/list/recover each
- SSO: popup → auth → postMessage → sign event
- window.nostr.js: drop-in on test page, call getPublicKey + signEvent
