# NVAULT - Developer Guide

## Overview
Nostr zero-access encrypted key vault with OAuth authentication (Google, GitHub, Twitter, Apple). Server stores NIP-49 `ncryptsec` strings; all encryption/decryption happens client-side.

## Architecture
- **Server**: Rust (axum + SQLite) in `/server/`
- **SDK**: JS/TS in `/sdk/` using `nostr-tools`
- **Frontend**: Preact + HTM from CDN (no build step)

## Commands

### Server
```bash
cd server
cargo build      # Build
cargo check      # Check compilation
cargo test       # Run tests
```

### SDK
```bash
cd sdk
bun run build    # TypeScript compilation
```

### Run Dev Server
```bash
cd server
cargo run        # Starts on 0.0.0.0:3000
```

## Key Files

### Server (`/server/`)
- `src/main.rs` - Bootstrap, routes, middleware
- `src/server.rs` - Route handlers (auth, vault, connections, status)
- `src/oauth.rs` - OAuth flows (Google, GitHub, Twitter, Apple)
- `src/session.rs` - Session management with cookies
- `src/storage.rs` - SQLite queries via sqlx
- `src/vault.rs` - Business logic
- `src/config.rs` - Configuration from `config.yaml`
- `migrations/` - SQL migrations

### SDK (`/sdk/`)
- `src/sso.ts` - `VaultClient` class (API + SSO + Nostr methods)
- `src/index.ts` - SDK exports
- `dist/` - Built output

### Frontend
- `server/index.html` - SPA with Preact/HTM (loads from CDN)

## OAuth Flow
1. User clicks provider button → `login(provider, usePopup=true)`
2. Popup opens → `/auth/{provider}` → OAuth provider
3. Callback → `/auth/{provider}/callback` → creates vault, sets session cookie
4. Popup redirects to app URL → polls `/api/status`
5. On auth success → sends `nvault:auth:success` to parent → closes
6. Parent receives message → updates UI

## SDK API

### VaultClient
```typescript
const vault = new VaultClient('http://localhost:3000');

// Auth
await vault.login('google', true);  // popup mode
await vault.login('google', false); // redirect mode

// Vault
await vault.status();
await vault.listKeys();
await vault.addKey(label, ncryptsec);
await vault.updateKey(id, label?, ncryptsec?);
await vault.deleteKey(id);
await vault.deleteVault();

// Connections
await vault.listConnections();
await vault.linkConnection(provider);
await vault.unlinkConnection(provider, providerId);

// Nostr SSO
await vault.getPublicKey();
await vault.signEvent(event);
await vault.getRelays();
await vault.nip04Encrypt(pubkey, plaintext);
await vault.nip04Decrypt(pubkey, ciphertext);

// Utility
await vault.encryptNip49(nsec, password);  // Client-side NIP-49 encryption
```

## NIP-49 Encryption
- Server **never** sees plaintext keys
- Clients encrypt nsec → ncryptsec before sending to server
- Use `vault.encryptNip49(nsec, password)` for client-side encryption
- SDK uses `nostr-tools/nip49` for encryption

## Configuration
Edit `server/config.yaml`:
- `bind` - Server address (default: `0.0.0.0:3000`)
- `database_url` - SQLite path
- `app_url` - Base URL for OAuth redirects
- `dev_mode` - Bypass OAuth for testing
- OAuth provider credentials (Google, GitHub, Twitter, Apple)

## Dev Mode
Set `dev_mode: true` in `config.yaml` to bypass OAuth and create vaults automatically.

## Cookies
- `__Host-nvault-session` - Session cookie
- `.secure(true)` only when `app_url` starts with `https://`
- HTTP localhost requires `.secure(false)`
