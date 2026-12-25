# Elyvienne — Technical Architecture & Specification

**Project Name:** Elyvienne  
**Document:** `TECH_SPEC.md`  
**Version:** 1.0.0  
**Status:** Approved Baseline for Implementation  
**Language / Runtime:** Rust (Edition 2024, Workspace Resolver 2)  
**Reference:** [PRD.md](./PRD.md)

---

## 1. System Overview & Cargo Workspace Architecture

Elyvienne is implemented as a modular **Rust Cargo Workspace** to guarantee memory safety, zero-copy/low-overhead in-memory streaming, deterministic zeroization of sensitive cryptographic material, and strict separation between the centralized authority (**Elyvienne Core**) and the edge decryption gateway (**Elyvienne Agent**).

### 1.1. Workspace Layout

```text
Elyvienne/
├── Cargo.toml                      # Workspace root (resolver = "2", edition = "2024")
├── PRD.md                          # Product Requirements Document
├── TECH_SPEC.md                    # This Technical Specification
└── crates/
    ├── elyvienne-common/           # Shared domain types, API DTOs, error codes
    ├── elyvienne-crypto/           # .enc format, envelope encryption, AEAD, KDF, signing, zeroize
    ├── elyvienne-cli/              # Encryption & inspection CLI tool
    ├── elyvienne-core/             # Centralized authorization & key management server
    └── elyvienne-agent/            # Client-side reverse-proxy in-memory decryption gateway
```

### 1.2. Crate Responsibilities

| Crate | Type | Responsibilities |
|---|---|---|
| `elyvienne-common` | Library | Domain types (`ClientId`, `ResourceId`, `KeyVersion`, `ClientStatus`, `Algorithm`), API v1 request/response DTOs, canonical error codes, replay-protection types. |
| `elyvienne-crypto` | Library | `ELVN` v1 `.enc` binary header encoder/decoder, chunked AEAD encryption/decryption (AES-256-GCM, ChaCha20-Poly1305), AES-256-KW key wrapping, HKDF-SHA-256, X25519 ephemeral transport wrapping, Ed25519 request/response signing, `Zeroizing` key buffers. |
| `elyvienne-cli` | Binary | Pre-deployment tooling: encrypt files/directories into `.enc`, inspect `.enc` metadata headers without decrypting, generate client keypairs/CSRs. |
| `elyvienne-core` | Binary + Lib | Centralized HTTP/TLS 1.3 + mTLS authority (`axum`, `rustls`, `sqlx`). Manages clients, KEK/DEK envelope unwrapping, key rotation, instant revocation, replay protection, and structured audit logs. |
| `elyvienne-agent` | Binary + Lib | Lightweight reverse-proxy behind Nginx (`tokio`, `axum`/`hyper`, `reqwest` + `rustls` mTLS). Resolves `.enc` files, authorizes via Core, caches short-lived wrapped/unwrapped DEKs in `Zeroizing` memory, decrypts chunks in memory, and streams HTTP responses. |

### 1.3. Approved Rust Crate Stack

All cryptographic primitives MUST use audited RustCrypto / `dalek-cryptography` crates. Custom cryptographic algorithms are strictly prohibited.

| Domain | Crate | Purpose |
|---|---|---|
| AEAD Encryption | `aes-gcm`, `chacha20poly1305` | Authenticated chunk encryption (AES-256-GCM primary, ChaCha20-Poly1305 alternative) |
| Key Wrapping | `aes-kw` | RFC 3394 AES-256-KW for Master→KEK, KEK→DEK, and ephemeral transport wrapping |
| Key Derivation | `hkdf`, `sha2` | HKDF-SHA-256 for transport wrapping key derivation and header digests |
| Asymmetric / Signatures | `ed25519-dalek`, `x25519-dalek` | Ed25519 request/response signatures; X25519 ephemeral key agreement for DEK delivery |
| Randomness & Memory | `rand`, `zeroize` | OS CSPRNG (`OsRng`) for nonces/keys; `Zeroize` / `Zeroizing` for automatic memory scrubbing |
| Async & HTTP | `tokio`, `axum`, `hyper`, `tower`, `reqwest` | Concurrent async I/O, HTTP server/client, streaming bodies |
| TLS 1.3 & mTLS | `rustls`, `tokio-rustls`, `axum-server` | Mutual TLS 1.3 between Agent and Core |
| Database | `sqlx` | Async SQLite (MVP) and PostgreSQL-compatible migrations/queries |
| Serialization & CLI | `serde`, `serde_json`, `clap`, `toml` | JSON API contracts, TOML configs, CLI argument parsing |
| Observability | `tracing`, `tracing-subscriber` | Structured JSON logging (configured to redact all key material) |

---

## 2. Encrypted File Format Specification (`.enc` — `ELVN` v1)

Every encrypted website resource is stored on disk with the `.enc` suffix (e.g., `index.html.enc`) using the big-endian **`ELVN` v1** binary format. Keys are never embedded in plaintext inside `.enc` files.

### 2.1. Binary Header Layout (Big-Endian)

| Offset | Field | Type | Size (Bytes) | Description |
|---|---|---|---|---|
| `0` | `magic` | `[u8; 4]` | 4 | Fixed magic bytes `b"ELVN"` (`0x454C564E`) |
| `4` | `format_version` | `u8` | 1 | Format version `0x01` |
| `5` | `algorithm_id` | `u8` | 1 | `0x01` = AES-256-GCM, `0x02` = ChaCha20-Poly1305 |
| `6` | `flags` | `u16` | 2 | Reserved flags (`0x0000`) |
| `8` | `key_version` | `u32` | 4 | Client KEK version used to wrap the DEK (`>= 1`) |
| `12` | `chunk_size` | `u32` | 4 | Plaintext chunk size in bytes. Default `65536` (64 KiB). Valid range: `4096` (4 KiB) to `4194304` (4 MiB). |
| `16` | `plaintext_size` | `u64` | 8 | Exact original unencrypted file size in bytes |
| `24` | `base_nonce` | `[u8; 12]` | 12 | 96-bit CSPRNG base nonce generated uniquely per file/encryption |
| `36` | `client_id_len` | `u16` | 2 | Byte length of `client_id` (1..=128) |
| `38` | `client_id` | UTF-8 | `client_id_len` | Registered client identifier |
| ... | `resource_id_len` | `u16` | 2 | Byte length of `resource_id` (1..=256) |
| ... | `resource_id` | UTF-8 | `resource_id_len` | Logical resource identifier (e.g., `/index.html`) |
| ... | `content_type_len` | `u16` | 2 | Byte length of `content_type` (1..=128) |
| ... | `content_type` | UTF-8 | `content_type_len` | MIME type (e.g., `text/html; charset=utf-8`) |
| ... | `wrapped_dek_len` | `u16` | 2 | Byte length of `wrapped_dek` (`40` for AES-256-KW over 32-byte DEK) |
| ... | `wrapped_dek` | `[u8]` | `wrapped_dek_len` | DEK wrapped by the client's KEK (`key_version`) |

Let `header_len` be the total byte length of the header above, and `raw_header_bytes = file[0..header_len]`.

### 2.2. Chunked AEAD Body & Framing

The body immediately follows `raw_header_bytes` and consists of $N$ contiguous authenticated chunks:

$$N = \max\left(1, \left\lceil \frac{\text{plaintext\_size}}{\text{chunk\_size}} \right\rceil\right)$$

- **Zero-Byte Files:** When `plaintext_size == 0`, $N = 1$. Chunk `0` encrypts an empty plaintext slice `&[]`, producing a `16`-byte authentication tag (`is_final = 1`).
- **Chunk Size & Stride:** Every non-final chunk (`chunk_index < N - 1`) has exact plaintext length `chunk_size` and ciphertext+tag length `chunk_size + 16`. The final chunk (`chunk_index == N - 1`) has plaintext length `plaintext_size - (N - 1) * chunk_size` (or `0` if empty) and ciphertext+tag length `final_pt_len + 16`.
- **O(1) HTTP Range Support:** Because every non-final chunk has a fixed stride of `chunk_size + 16` bytes, the byte offset of any `chunk_index` in the `.enc` file is:
  $$\text{file\_offset}(\text{chunk\_index}) = \text{header\_len} + \text{chunk\_index} \times (\text{chunk\_size} + 16)$$

### 2.3. Per-Chunk Nonce Derivation

Nonces MUST never repeat for the same DEK. Each chunk derives a unique 96-bit nonce from `base_nonce` and `chunk_index` (`u64`):

```text
chunk_nonce[0..4]  = base_nonce[0..4]
chunk_nonce[4..12] = base_nonce[4..12] XOR (chunk_index as u64).to_be_bytes()
```

### 2.4. Per-Chunk Additional Authenticated Data (AAD)

Each chunk binds its position, finality, and the entire file header via a **41-byte AAD**:

```text
aad (41 bytes) = SHA-256(raw_header_bytes)          [32 bytes]
              || (chunk_index as u64).to_be_bytes() [ 8 bytes]
              || [is_final: u8]                     [ 1 byte: 0x01 if chunk_index == N - 1, else 0x00]
```

**Security Guarantees:**
1. **Header Integrity:** Modifying `client_id`, `resource_id`, `key_version`, `plaintext_size`, `content_type`, or `wrapped_dek` invalidates every chunk's AEAD tag.
2. **Anti-Reordering & Anti-Deletion:** Swapping, duplicating, or dropping middle chunks fails `chunk_index` verification.
3. **Anti-Truncation:** Truncating the file before the final chunk fails because the last readable chunk has `is_final = 0x00` while the reader expects `is_final = 0x01` (and total decrypted bytes will not equal `plaintext_size`).
4. **Fail-Closed Release:** Plaintext for a chunk MUST NEVER be emitted to the caller or HTTP stream until its 16-byte AEAD authentication tag is verified.

---

## 3. Key Hierarchy, Envelope Encryption & Key Rotation

### 3.1. Three-Tier Key Hierarchy

```text
ELYVIENNE MASTER KEY (256-bit, Core-only, HSM/Env/KMS, never in DB or logs)
        │
        │  AES-256-KW (RFC 3394)
        ▼
CLIENT KEY ENCRYPTION KEY — KEK (256-bit per client_id + key_version, stored wrapped in Core DB)
        │
        │  AES-256-KW (RFC 3394)
        ▼
RESOURCE DATA ENCRYPTION KEY — DEK (256-bit random per resource, stored wrapped in .enc header)
        │
        │  AES-256-GCM / ChaCha20-Poly1305
        ▼
ENCRYPTED WEBSITE RESOURCES (.enc chunks)
```

### 3.2. Key Versioning & Zero-Downtime Rotation

Each client maintains versioned KEKs in `client_keys`:
- `ACTIVE`: Used for new encryptions and authorized for decryption. Exactly one `ACTIVE` key version per client at any time.
- `DECRYPT_ONLY`: Previous key versions retained during migration/rotation. Authorized for decryption of existing `.enc` files, but not for new encryptions.
- `REVOKED`: Permanently invalidated. Any decryption request referencing a `REVOKED` key version is immediately rejected.

During key rotation (`POST /api/v1/clients/{client_id}/keys/rotate`):
1. Core transitions the current `ACTIVE` key version to `DECRYPT_ONLY` (or `REVOKED` if emergency rotation is requested).
2. Core generates a new random 256-bit KEK, increments `key_version`, wraps it with the Master Key via AES-256-KW, and stores it as `ACTIVE`.
3. Existing `.enc` files continue to be served without downtime while newly encrypted deployments use the new `key_version`.

### 3.3. Secure Runtime DEK Delivery (Core → Agent)

Core never sends Master Keys or KEKs to the Agent, and never sends a raw unwrapped DEK in plaintext JSON.

1. **Agent Request:** Agent generates an ephemeral X25519 keypair `(eph_sk, eph_pk)` and sends `eph_pk` alongside `wrapped_dek` (from the `.enc` header), `client_id`, `resource_id`, `key_version`, `request_id`, and `timestamp`, signed with the Agent's Ed25519 private key.
2. **Core Verification & Unwrap:** Core verifies mTLS identity, Agent Ed25519 signature, replay window, client status (`ACTIVE`), and key status (`ACTIVE` or `DECRYPT_ONLY`). Core unwraps the Client KEK using the Master Key, then unwraps the `DEK` from `wrapped_dek`.
3. **Ephemeral Transport Re-Wrap:** Core generates its own ephemeral X25519 keypair `(core_eph_sk, core_eph_pk)`, computes `shared_secret = X25519(core_eph_sk, agent_eph_pk)`, derives a 256-bit transport key via:
   ```text
   transport_kek = HKDF-SHA-256(
       salt = sha256(client_id || resource_id || request_id),
       ikm  = shared_secret,
       info = b"elyvienne-v1-dek-transport"
   )
   ```
   Core wraps the DEK with `transport_kek` using AES-256-KW (`transport_wrapped_dek`, 40 bytes) and returns `core_eph_pk` + `transport_wrapped_dek` in an Ed25519-signed response.
4. **Agent Unwrap:** Agent verifies Core's Ed25519 signature, derives `transport_kek`, unwraps the DEK directly into `Zeroizing<[u8; 32]>`, and drops `eph_sk` (zeroized).

---

## 4. Transport Security (mTLS), Replay Protection & Caching

### 4.1. Mutual TLS (TLS 1.3)

- All Core ↔ Agent communication MUST use **TLS 1.3** via `rustls` with **Mutual TLS (mTLS)** enabled.
- Core validates the Agent's client certificate against the Elyvienne CA and verifies that the certificate's Subject CN / SAN or SHA-256 fingerprint matches the `client_id` registered in the `clients` table.

### 4.2. Replay Protection

Every Agent request to Core includes:
- `request_id`: Unique 128-bit identifier (UUID v7 or CSPRNG hex).
- `timestamp`: Unix epoch seconds (UTC).
- `signature`: Ed25519 signature over canonical request payload (`method || path || client_id || resource_id || key_version || request_id || timestamp || sha256(wrapped_dek)`).

Core enforces:
1. `|server_now - timestamp| <= 30` seconds.
2. `request_id` has not been seen in Core's bounded 60-second TTL replay cache.
3. Ed25519 signature verifies against the client's registered public key.

### 4.3. Short-Lived Authorization Cache (Agent)

To minimize Core latency on repeated asset requests without compromising revocation:
- **Cache Key:** `(client_id, resource_id, key_version, sha256(wrapped_dek))`
- **Cache Value:** `Zeroizing<[u8; 32]>` (DEK) + `authorization_id` + `expires_at`
- **Eviction & TTL:** Bounded LRU cache. Effective TTL = `min(agent_max_cache_ttl, response.expires_at - now)` (recommended default: 15–30 seconds).
- **Fail-Closed Policy:** On Core timeout, network error, 401/403, or expired cache entry, Agent MUST fail closed (HTTP `403` or `503`) and MUST NEVER serve stale/expired cached keys or bypass authorization.
- **Revocation / Suspension:** When Core marks a client `SUSPENDED` or `REVOKED`, all new authorization requests are rejected immediately, and any active Agent cache entries expire within the short lease window.

---

## 5. Database Schema (Elyvienne Core)

MVP targets **SQLite** via `sqlx`, using ANSI-compatible types for straightforward migration to **PostgreSQL**.

```sql
CREATE TABLE IF NOT EXISTS clients (
    client_id           TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED')),
    mtls_cert_sha256    TEXT NOT NULL UNIQUE,
    ed25519_public_key  TEXT NOT NULL,
    expires_at          TEXT,                       -- ISO-8601 UTC or NULL
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_keys (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id           TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    key_version         INTEGER NOT NULL,
    wrapped_kek         BLOB NOT NULL,              -- KEK wrapped by Master Key (AES-256-KW, 40 bytes)
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DECRYPT_ONLY', 'REVOKED')),
    created_at          TEXT NOT NULL,
    rotated_at          TEXT,
    revoked_at          TEXT,
    UNIQUE (client_id, key_version)
);

CREATE INDEX IF NOT EXISTS idx_client_keys_lookup
    ON client_keys (client_id, key_version, status);

CREATE TABLE IF NOT EXISTS authorizations (
    authorization_id    TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    resource_id         TEXT NOT NULL,
    key_version         INTEGER NOT NULL,
    request_id          TEXT NOT NULL UNIQUE,
    decision            TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY')),
    deny_reason         TEXT,
    issued_at           TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authorizations_client_time
    ON authorizations (client_id, issued_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type          TEXT NOT NULL,              -- AUTH_SUCCESS, AUTH_FAIL, DECRYPT_ALLOW, DECRYPT_DENY, KEY_ROTATE, CLIENT_REVOKE, STATUS_CHANGE
    client_id           TEXT,
    resource_id         TEXT,
    actor               TEXT NOT NULL,              -- 'agent:<client_id>' or 'admin:<id>'
    outcome             TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE')),
    detail_json         TEXT NOT NULL,              -- Structured metadata; NEVER contains keys or plaintext
    created_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_client_time
    ON audit_logs (client_id, created_at);
```

---

## 6. API Contract (v1)

All endpoints use `application/json` over TLS 1.3. Error responses follow a uniform envelope:

```json
{
  "error": {
    "code": "CLIENT_SUSPENDED",
    "message": "Client authorization is currently suspended"
  }
}
```

### 6.1. `POST /api/v1/agent/authenticate`
Validates Agent mTLS certificate + Ed25519 signature and returns current client authorization status.

- **Request:**
```json
{
  "client_id": "client_123",
  "request_id": "0194b1a2-7c00-7000-8000-000000000001",
  "timestamp": 1766683200,
  "signature": "<base64_ed25519_sig>"
}
```
- **Response (`200 OK`):**
```json
{
  "authenticated": true,
  "client_id": "client_123",
  "status": "ACTIVE",
  "active_key_version": 3,
  "server_time": "2026-12-26T00:20:00Z"
}
```
- **Error Codes:** `401 UNAUTHORIZED` (mTLS/signature mismatch), `403 CLIENT_SUSPENDED | CLIENT_REVOKED | CLIENT_EXPIRED`.

### 6.2. `POST /api/v1/decrypt/authorize`
Authorizes decryption of a specific resource and returns the ephemerally wrapped DEK.

- **Request:**
```json
{
  "client_id": "client_123",
  "resource_id": "/index.html",
  "key_version": 3,
  "wrapped_dek": "<base64_40_bytes>",
  "agent_ephemeral_pubkey": "<base64_x25519_32_bytes>",
  "request_id": "0194b1a2-7c00-7000-8000-000000000002",
  "timestamp": 1766683201,
  "signature": "<base64_ed25519_sig>"
}
```
- **Response (`200 OK`):**
```json
{
  "authorized": true,
  "authorization_id": "auth_789",
  "expires_at": "2026-12-26T00:20:31Z",
  "algorithm": "AES-256-GCM",
  "core_ephemeral_pubkey": "<base64_x25519_32_bytes>",
  "transport_wrapped_dek": "<base64_40_bytes>",
  "core_signature": "<base64_ed25519_sig>"
}
```
- **Error Codes:** `400 INVALID_REQUEST`, `401 AUTHENTICATION_FAILED | REPLAY_DETECTED`, `403 CLIENT_SUSPENDED | CLIENT_REVOKED | CLIENT_EXPIRED | KEY_REVOKED`, `404 KEY_VERSION_NOT_FOUND`.

### 6.3. `GET /api/v1/clients/{client_id}/status`
- **Response (`200 OK`):**
```json
{
  "client_id": "client_123",
  "status": "ACTIVE",
  "active_key_version": 3,
  "updated_at": "2026-12-26T00:15:00Z"
}
```

### 6.4. `POST /api/v1/clients/{client_id}/keys/rotate`
Rotates the client's KEK to a new `key_version`.
- **Request:** `{ "emergency": false }` (if `true`, previous `ACTIVE` key is marked `REVOKED` instead of `DECRYPT_ONLY`).
- **Response (`200 OK`):**
```json
{
  "client_id": "client_123",
  "previous_key_version": 3,
  "new_key_version": 4,
  "previous_key_status": "DECRYPT_ONLY"
}
```

### 6.5. `POST /api/v1/clients/{client_id}/revoke`
Permanently revokes client authorization and marks all active/decrypt-only keys `REVOKED`.
- **Request:** `{ "reason": "compromised_host" }`
- **Response (`200 OK`):** `{ "client_id": "client_123", "status": "REVOKED" }`

### 6.6. Admin MVP Endpoints
- `POST /api/v1/clients` — Registers a new client (`client_id`, `name`, `mtls_cert_sha256`, `ed25519_public_key`) and provisions `key_version = 1`. Returns `201 Created`.
- `PATCH /api/v1/clients/{client_id}/status` — Updates status between `ACTIVE`, `SUSPENDED`, and `EXPIRED` (cannot un-revoke a `REVOKED` client). Returns `200 OK`.

---

## 7. Nginx Reverse-Proxy Integration & Security Hardening

### 7.1. Nginx Configuration (No Disk Buffering)

Nginx MUST disable proxy disk buffering so decrypted plaintext is never written to Nginx temporary files on disk:

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        # Critical: prevent Nginx from buffering decrypted responses to disk
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_max_temp_file_size 0;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### 7.2. Path Resolution & Traversal Protection

When Elyvienne Agent receives an HTTP path (e.g., `/`, `/assets/app.js`):
1. Reject any path containing `..`, null bytes (`\0`), or backslashes (`\`).
2. Normalize `/` or directory paths ending in `/` to append `index.html`.
3. Map `<normalized_path>` to `<storage_root>/<normalized_path>.enc`.
4. Canonicalize `<storage_root>` and verify the resolved file path starts with the canonical `<storage_root>` prefix before opening.
5. Verify that the `.enc` header's `client_id` matches the Agent's configured `client_id`.

### 7.3. Memory & Logging Hygiene

- All DEKs, KEKs, Master Keys, ephemeral private keys, and plaintext chunk buffers MUST be wrapped in `zeroize::Zeroizing` or explicitly zeroized on drop.
- Agent MUST NEVER create temporary plaintext files on disk.
- Structured logs (`tracing`) MUST NEVER log Master Keys, KEKs, DEKs, wrapped key bytes, private keys, or decrypted content.

---

## 8. Implementation & Verification Plan (Phases 1–4)

### Phase 1 — Cryptographic Foundation (`elyvienne-common`, `elyvienne-crypto`, `elyvienne-cli`)
- **Deliverables:**
  - Cargo workspace setup (`Cargo.toml` + `crates/elyvienne-common`, `crates/elyvienne-crypto`, `crates/elyvienne-cli`).
  - `ELVN` v1 binary header encoder/decoder with strict bounds validation.
  - Chunked AEAD encrypt/decrypt engine (AES-256-GCM & ChaCha20-Poly1305) supporting both full-buffer and streaming/range chunk decryption.
  - Master → KEK → DEK envelope encryption (`aes-kw`) and X25519 + HKDF-SHA-256 transport wrapping + Ed25519 signing.
  - CLI commands: `elyvienne encrypt`, `elyvienne inspect`.
- **Verification Tests:**
  - Round-trip encrypt/decrypt for 0-byte, 1-byte, exact chunk-boundary (`65536` bytes), `65537` bytes, and multi-chunk files.
  - Tamper tests: flip 1 bit in header (`client_id`, `key_version`, `plaintext_size`), flip 1 bit in ciphertext/tag, swap two chunks, delete middle chunk, truncate final chunk → all MUST fail before releasing plaintext.
  - Nonce uniqueness check across chunks and across encryptions.

### Phase 2 — Elyvienne Core (`elyvienne-core`)
- **Deliverables:**
  - `sqlx` SQLite migrations & repository layer (`clients`, `client_keys`, `authorizations`, `audit_logs`).
  - `rustls` TLS 1.3 + mTLS server with certificate SHA-256 verification.
  - Replay protection middleware/service (`timestamp` window + `request_id` TTL cache + Ed25519 signature check).
  - All v1 endpoints (`authenticate`, `authorize`, `status`, `rotate`, `revoke`, admin client registration/status).
- **Verification Tests:**
  - End-to-end client registration → authentication → DEK unwrap & ephemeral re-wrap.
  - Status enforcement: `SUSPENDED`, `REVOKED`, `EXPIRED` reject authorization with `403`.
  - Key rotation: `DECRYPT_ONLY` old version still works; `emergency: true` revokes old version immediately.
  - Replay attack rejection (`request_id` reuse, stale timestamp).

### Phase 3 — Elyvienne Agent (`elyvienne-agent`)
- **Deliverables:**
  - Path resolver with traversal protection and `.enc` header reader.
  - Core mTLS client with configurable timeouts and ephemeral X25519 key exchange.
  - Bounded short-lived LRU authorization cache (`Zeroizing` DEKs).
  - In-memory chunked HTTP response streamer (with MIME `Content-Type`, `Content-Length`, and `Range` support).
- **Verification Tests:**
  - Streamed decryption matches original plaintext byte-for-byte with zero disk writes.
  - Fail-closed behavior when Core is unreachable, returns `403`, or `.enc` tag is invalid.
  - Cache hit avoids Core round-trip within TTL, and expires cleanly after TTL.

### Phase 4 — Nginx Integration & End-to-End Verification
- **Deliverables:**
  - Reference `nginx.conf` with `proxy_buffering off;` and `proxy_max_temp_file_size 0;`.
  - Integration test script / harness covering: encrypt site → start Core → start Agent → request via HTTP/Nginx → verify plaintext → suspend/revoke client → verify immediate rejection → rotate key → verify zero-downtime decryption.
