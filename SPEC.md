# NVAULT-01: Nostr Zero-Access Encrypted Key Vault

## Abstract

NVAULT-01 defines a protocol for storing and recovering Nostr secret keys using a
zero-access encrypted vault service. The vault server stores only NIP-49 `ncryptsec`
strings and can never access plaintext secret keys. Users authenticate via third-party
OAuth providers (Twitter/X, Google, GitHub, Apple), and decrypted keys are delivered
only to the authenticated browser client after entering a vault passphrase.

## Terminology

- **user**: A person who owns a Nostr secret key and wants to store/recover it.
- **client**: A browser-based application (Nostr client or nvault web app).
- **vault server**: The nvault server that stores encrypted key material and handles
  OAuth flows.
- **vault passphrase**: A passphrase chosen by the user, used exclusively for
  NIP-49 encryption/decryption. Never sent to the server.
- **ncryptsec**: A NIP-49 encrypted private key string (`ncryptsec1...`).
- **connection**: An OAuth account linked to a vault.
- **key entry**: A labeled ncryptsec stored in a vault.

## Key Properties

1. **Zero-access**: The server cannot decrypt stored ncryptsec values under any
   circumstances. The vault passphrase never leaves the client.
2. **Standard encryption**: Uses NIP-49 `ncryptsec` format (scrypt + XChaCha20-Poly1305)
   — no custom cryptography.
3. **Recovery**: Users can recover their nsec from any device by authenticating via
   OAuth and entering their vault passphrase.
4. **Single sign-in**: Nostr clients can use nvault as a login method via popup +
   postMessage flow, or via a drop-in NIP-07 `window.nostr` script.
5. **Multi-provider**: Users can link multiple OAuth providers to a single vault for
   redundant access.
6. **Multi-key**: Users can store multiple labeled ncryptsec values in one vault
   (identity, posting, bot, etc.).

## Cryptographic Specification

All cryptographic operations use NIP-49. The server performs **no** encryption or
decryption. See https://github.com/nostr-protocol/nips/blob/master/49.md for the
full NIP-49 specification.

### Encryption (client-side only)

```
ncryptsec = NIP49_encrypt(nsec_bytes, passphrase, log_n=18)
```

- **scrypt** key derivation with `log_n=18` (256 MiB, ~500ms on modern browsers)
- **XChaCha20-Poly1305** authenticated encryption
- Output: `ncryptsec1...` bech32 string (91 bytes pre-encoding)

### Decryption (client-side only)

```
nsec_bytes = NIP49_decrypt(ncryptsec, passphrase)
```

Fails if passphrase is wrong (authentication tag validation).

## Protocol Flows

### 1. Registration

```
Client                                    Server
  |                                          |
  | 1. User clicks "Login with X"           |
  |---------------------------------------->|
  |                                          | 2. 302 redirect to OAuth provider
  |<----------------------------------------|
  |                                          |
  | 3. User authorizes on OAuth provider    |
  |                                          |
  | 4. OAuth callback ?code=...             |
  |---------------------------------------->|
  |                                          | 5. Exchange code for tokens
  |                                          | 6. Get user info from provider
  |                                          | 7. Create vault + connection
  |                                          | 8. Set session cookie
  |                                          |
  |    302 redirect to app (session set)     |
  |<----------------------------------------|
  |                                          |
  | 9. User enters nsec + passphrase + label |
  | 10. ncryptsec = NIP49_encrypt(nsec,     |
  |     passphrase, log_n=18)               |
  |                                          |
  | 11. POST /vault/keys                     |
  |     {label, ncryptsec}                   |
  |---------------------------------------->|
  |                                          | 12. Store key entry
  |                                          |
  |    {id, label, created_at}               |
  |<----------------------------------------|
```

### 2. Recovery

```
Client                                    Server
  |                                          |
  | 1. User clicks "Login with X"           |
  |---------------------------------------->|
  |                                          | 2. OAuth redirect
  |<----------------------------------------|
  |                                          |
  | 3. User authorizes on OAuth provider    |
  |                                          |
  | 4. OAuth callback ?code=...             |
  |---------------------------------------->|
  |                                          | 5. Exchange code, find existing vault
  |                                          | 6. Set session cookie
  |                                          |
  |    302 redirect to app (session set)     |
  |<----------------------------------------|
  |                                          |
  | 7. GET /vault/keys                       |
  |---------------------------------------->|
  |                                          |
  |    [{id, label, ncryptsec, created_at}]   |
  |<----------------------------------------|
  |                                          |
  | 8. User selects key, enters passphrase  |
  | 9. nsec = NIP49_decrypt(ncryptsec,       |
  |     passphrase)                          |
  | 10. nsec in memory only                  |
```

### 3. Single Sign-In (postMessage)

For Nostr clients that embed the nvault SDK:

```
Nostr Client                              Nvault Popup
  |                                          |
  | 1. NVault.sso(origin)                    |
  |    → window.open(nvault/sso?origin=...)   |
  |----------------------------------------->|
  |                                          |
  |                               2. User authenticates (OAuth)
  |                               3. User selects key + enters passphrase
  |                               4. ncryptsec decrypted → nsec
  |                                          |
  | 5. window.postMessage({                  |
  |      type: "nvault:sso",                 |
  |      nsec: "<hex>",                      |
  |      npub: "<hex>"                       |
  |    }, origin)                            |
  |<-----------------------------------------|
  |                                          |
  | 6. Verify event.origin === expected     |
  | 7. nsec available for Nostr client       |
```

**SSO URL format:**
```
https://nvault.example.com/sso?origin=<encoded_origin>
```

The `origin` parameter must match the `event.origin` verified on the `message`
event listener.

**postMessage payload:**
```json
{
    "type": "nvault:sso",
    "nsec": "<hex-encoded 32-byte secret key>",
    "npub": "<hex-encoded 32-byte public key>"
}
```

### 4. Drop-in NIP-07 (window.nostr.js equivalent)

A `<script>` tag that injects a NIP-07 compatible `window.nostr` interface. Any
site already using `window.nostr` works with zero code changes.

```
Site (existing NIP-07 code)               Nvault Script
  |                                          |
  | 1. window.nostr.getPublicKey()           |
  |----------------------------------------->|
  |                                          | 2. First call? Open popup
  |                                          | 3. User authenticates (OAuth + passphrase)
  |                                          | 4. nsec received via postMessage
  |                                          | 5. Cache nsec in memory
  |                                          | 6. Derive npub from nsec
  |                                          |
  |    Promise<npub_hex>                     |
  |<-----------------------------------------|
  |                                          |
  | 7. window.nostr.signEvent(event)         |
  |----------------------------------------->|
  |                                          | 8. Sign locally with cached nsec
  |                                          |
  |    Promise<signed_event>                 |
  |<-----------------------------------------|
```

**Usage:**
```html
<script src="https://nvault.example.com/js/nvault.js"></script>
```

**Supported NIP-07 methods:**
- `getPublicKey()` — returns npub hex
- `signEvent(event)` — returns signed event
- `getRelays()` — returns relay list (configurable)
- `nip04.encrypt(pubkey, plaintext)` — NIP-04 encryption
- `nip04.decrypt(pubkey, ciphertext)` — NIP-04 decryption
- `nip44.encrypt(pubkey, plaintext)` — NIP-44 encryption
- `nip44.decrypt(pubkey, ciphertext)` — NIP-44 decryption

### 5. Link Additional OAuth Provider

```
Client                                    Server
  |                                          |
  | 1. POST /connections/{provider}         |
  |    (session cookie from existing login)  |
  |---------------------------------------->|
  |                                          | 2. 302 redirect to OAuth provider
  |<----------------------------------------|
  |                                          |
  | 3. User authorizes on new provider      |
  |                                          |
  | 4. OAuth callback ?code=...             |
  |---------------------------------------->|
  |                                          | 5. Exchange code, get user info
  |                                          | 6. Link connection to existing vault
  |                                          |
  |    {provider, provider_id, display_name} |
  |<----------------------------------------|
```

### 6. Change Vault Passphrase

```
Client                                    Server
  |                                          |
  | 1. User enters old + new passphrase     |
  | 2. Decrypt nsec with old passphrase     |
  | 3. ncryptsec = NIP49_encrypt(nsec,      |
  |     new_passphrase, log_n=18)           |
  |                                          |
  | 4. PUT /vault/keys/{id}                 |
  |    {ncryptsec}                           |
  |---------------------------------------->|
  |                                          | 5. Replace stored ncryptsec
  |                                          |
  |    {status: "ok"}                        |
  |<----------------------------------------|
```

Note: passphrase change must be done per key entry.

## Server API

All authenticated endpoints require a session cookie (`__Host-nvault-session`).

### Authentication

| Endpoint | Method | Description |
|---|---|---|
| `GET /auth/{provider}` | GET | Initiate OAuth flow. 302 redirect to provider. |
| `GET /auth/{provider}/callback` | GET | OAuth callback. Exchanges code, creates/finds vault, sets session cookie. Redirects to app. |

Supported `{provider}` values: `twitter`, `google`, `github`, `apple`.

### Vault

| Endpoint | Method | Auth | Request Body | Response |
|---|---|---|---|---|
| `POST /vault/keys` | POST | Session | `{label: string, ncryptsec: string}` | `{id, label, created_at}` |
| `GET /vault/keys` | GET | Session | — | `[{id, label, ncryptsec, created_at}]` |
| `PUT /vault/keys/{id}` | PUT | Session | `{label?: string, ncryptsec?: string}` | `{id, label, updated_at}` |
| `DELETE /vault/keys/{id}` | DELETE | Session | — | `{status: "ok"}` |
| `DELETE /vault` | DELETE | Session | — | `{status: "ok"}` (deletes vault + all keys + connections) |

### Connections

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `GET /connections` | GET | Session | List linked OAuth accounts |
| `POST /connections/{provider}` | POST | Session | Initiate linking a new provider (302 redirect) |
| `DELETE /connections/{provider}/{provider_id}` | DELETE | Session | Unlink an OAuth account |

### SSO

| Endpoint | Method | Description |
|---|---|---|
| `GET /sso` | GET | SSO entry point. Query param: `origin` |

## Data Model

### `vaults`

| Column | Type | Description |
|---|---|---|
| `id` | BLOB (16) | UUID primary key |
| `created_at` | INTEGER | Unix timestamp |
| `updated_at` | INTEGER | Unix timestamp |

### `keys`

| Column | Type | Description |
|---|---|---|
| `id` | BLOB (16) | UUID primary key |
| `vault_id` | BLOB (16) | Foreign key → vaults.id (CASCADE delete) |
| `label` | TEXT | User-assigned label (e.g., "identity", "posting") |
| `ncryptsec` | TEXT | NIP-49 encrypted private key string |
| `created_at` | INTEGER | Unix timestamp |
| `updated_at` | INTEGER | Unix timestamp |

### `connections`

| Column | Type | Description |
|---|---|---|
| `id` | BLOB (16) | UUID primary key |
| `vault_id` | BLOB (16) | Foreign key → vaults.id (CASCADE delete) |
| `provider` | TEXT | OAuth provider name (`twitter`, `google`, `github`, `apple`) |
| `provider_id` | TEXT | User ID from the OAuth provider |
| `access_token` | TEXT | Encrypted at rest with server key |
| `refresh_token` | TEXT | Encrypted at rest with server key |
| `token_expires_at` | INTEGER | Token expiry timestamp |
| `display_name` | TEXT | User's name/handle on the provider |
| `created_at` | INTEGER | Unix timestamp |

Constraint: `UNIQUE(provider, provider_id)` — one vault per OAuth account.

### `sessions`

| Column | Type | Description |
|---|---|---|
| `id` | BLOB (16) | UUID primary key |
| `vault_id` | BLOB (16) | Foreign key → vaults.id (CASCADE delete) |
| `token_hash` | TEXT | SHA-256 of session cookie value |
| `created_at` | INTEGER | Unix timestamp |
| `expires_at` | INTEGER | Unix timestamp |

## OAuth Provider Configuration

### Twitter/X

- **Protocol**: OAuth 2.0 with PKCE
- **Authorization URL**: `https://twitter.com/i/oauth2/authorize`
- **Token URL**: `https://api.twitter.com/2/oauth2/token`
- **Scopes**: `tweet.read users.read`
- **User info**: `https://api.twitter.com/2/users/me`

### Google

- **Protocol**: OAuth 2.0
- **Authorization URL**: `https://accounts.google.com/o/oauth2/v2/auth`
- **Token URL**: `https://oauth2.googleapis.com/token`
- **Scopes**: `openid email profile`
- **User info**: `https://openidconnect.googleapis.com/v1/userinfo`

### GitHub

- **Protocol**: OAuth 2.0
- **Authorization URL**: `https://github.com/login/oauth/authorize`
- **Token URL**: `https://github.com/login/oauth/access_token`
- **Scopes**: `read:user user:email`
- **User info**: `https://api.github.com/user`

### Apple

- **Protocol**: Sign in with Apple (OAuth 2.0 + JWT)
- **Authorization URL**: `https://appleid.apple.com/auth/authorize`
- **Token URL**: `https://appleid.apple.com/auth/token`
- **Scopes**: `name email`
- **User info**: Decoded from `id_token` JWT

## Security Considerations

1. **Zero-access guarantee**: The vault passphrase never leaves the client. The
   server only stores `ncryptsec` strings which are encrypted under NIP-49. Without
   the passphrase, the ncryptsec is cryptographically indecipherable.

2. **Memory hygiene**: The vault passphrase and decrypted nsec should be cleared
   from browser memory (zeroed) immediately after use, per NIP-49 recommendations.

3. **Brute-force resistance**: NIP-49 with `log_n=18` requires 256 MiB of memory per
   scrypt derivation, making offline brute-force attacks extremely expensive even
   with weak passphrases.

4. **OAuth token encryption**: Access tokens and refresh tokens stored on the server
   are encrypted at rest with a server-side key. This protects tokens if the database
   is compromised but does not affect the zero-access guarantee for ncryptsec values.

5. **Session security**: Session tokens use HTTP-only, Secure, SameSite=Strict
   cookies. Session tokens are hashed (SHA-256) before storage.

6. **Origin verification**: The SSO postMessage flow requires strict `event.origin`
   verification. The receiving client must only accept messages from the nvault domain.

7. **Rate limiting**: Login attempts should be rate-limited to prevent online
   brute-force attacks on ncryptsec decryption.

8. **Vault deletion**: Irreversible. If the user has not backed up their nsec
   elsewhere, it will be permanently lost.

9. **ncryptsec confidentiality**: Per NIP-49, it is not recommended to publish
   ncryptsec values publicly. The server should not expose them without
   authentication.

## Comparison with NIP-46

| | NIP-46 (Remote Signing) | NVAULT-01 (Key Vault) |
|---|---|---|
| **Communication** | Nostr relays (kind:24133) | HTTPS REST API |
| **Key exposure** | nsec stays on bunker | nsec delivered to client after auth |
| **Auth** | bunker:// or nostrconnect:// URI | OAuth (Twitter, Google, GitHub, Apple) |
| **Encryption** | NIP-44 between client and bunker | NIP-49 ncryptsec (client-side only) |
| **Use case** | Continuous signing without key exposure | Key recovery + SSO login |
| **Trust model** | Trust bunker to sign correctly | Trust server to store but not exfiltrate ncryptsec |
| **Offline** | Requires bunker online | Works after single retrieval |
