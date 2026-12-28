<p align="center">
  <img src="./docs/assets/elyvienne-logo.svg" alt="Elyvienne Logo" width="540" />
</p>

<p align="center">
  🌐 <strong>English</strong> · <a href="./README.id.md">Bahasa Indonesia</a> · <a href="./README.zh-CN.md">简体中文</a>
</p>

# Elyvienne

> **Nothing Revealed Without Authorization.**

[![Release: v2.0.0](https://img.shields.io/badge/Release-v2.0.0-brightgreen.svg)](https://github.com/AlulCode45/Elyvienne/releases/tag/v2.0.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](https://www.rust-lang.org/)
[![TLS](https://img.shields.io/badge/Transport-TLS%201.3%20mTLS-green.svg)](#4-runtime-decryption--authorization-flow)
[![Crypto](https://img.shields.io/badge/AEAD-AES--256--GCM%20%7C%20ChaCha20--Poly1305-purple.svg)](#7-encrypted-file-format-elvn-v1-enc)

**Elyvienne** is a centralized cryptographic authorization and runtime **in-memory decryption** infrastructure written in **Rust**. It protects website source files at rest (`.enc`) on client servers while delegating key management, access control, rotation, and instant revocation to a centralized authority (**Elyvienne Core**).

- **Product Requirements:** [PRD.md](./PRD.md)
- **Technical Architecture & Specification:** [TECH_SPEC.md](./TECH_SPEC.md)
- **Architecture Deep Dive:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **HTTP API Reference:** [docs/API_REFERENCE.md](./docs/API_REFERENCE.md)
- **CLI User Guide:** [docs/CLI_GUIDE.md](./docs/CLI_GUIDE.md)
- **Production Deployment Guide:** [deploy/DEPLOYMENT.md](./deploy/DEPLOYMENT.md)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Changelog & v2.0 Roadmap:** [CHANGELOG.md](./CHANGELOG.md), [docs/ROADMAP_V2.md](./docs/ROADMAP_V2.md), [PRD_V2.md](./PRD_V2.md), [TECH_SPEC_V2.md](./TECH_SPEC_V2.md), [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## 1. Key Features

- **Encrypted at Rest (`.enc`):** Source files (`HTML`, `CSS`, `JS`, images, binaries) are encrypted pre-deployment using `ELVN` v1 chunked AEAD (`AES-256-GCM` or `ChaCha20-Poly1305`).
- **Zero Plaintext on Disk:** **Elyvienne Agent** decrypts chunks exclusively in memory (`Zeroizing` buffers) and streams responses directly to Nginx with `proxy_buffering off` and `proxy_max_temp_file_size 0`.
- **Centralized Envelope Key Management:** Three-tier hierarchy (**Master Key → Client KEK → Resource DEK**) using RFC 3394 `AES-256-KW`. Master keys never leave Core.
- **Mutual TLS 1.3 + Ephemeral Key Exchange:** Agent ↔ Core communication uses TLS 1.3 mTLS with certificate SHA-256 pinning, Ed25519 request/response signatures, replay protection, and ephemeral `X25519 + HKDF-SHA-256` DEK delivery.
- **Fail-Closed Posture:** Any Core outage, timeout, suspended/revoked client status, key revocation, or AEAD tag mismatch immediately rejects the request without releasing plaintext.
- **Zero-Downtime Key Rotation & Instant Revocation:** Normal rotation keeps prior KEKs as `DECRYPT_ONLY`; emergency rotation or client revocation invalidates access immediately.
- **HTTP `Range` & `HEAD` Support:** Fixed-stride chunking enables $O(1)$ byte-offset seeking for `206 Partial Content` responses.
- **Universal v2.0 Ecosystem:** C-ABI shared library (`elyvienne-ffi`), native SDKs for **Python**, **Node.js**, **PHP**, and **Go**, Linux read-only virtual filesystem (`elyvienne-fuse`), Multi-Admin **RBAC**, **Vault Transit** KMS integration, and **Redis** Pub/Sub revocation bus.

---

## 2. System Architecture

```mermaid
flowchart TB
    Visitor["Website Visitor (Browser / Client)"]
    Nginx["Client Nginx Reverse Proxy (proxy_buffering off)"]
    Agent["Elyvienne Agent (In-Memory Decryption Gateway)"]
    Storage[("Client Storage (.enc files only)")]
    Cache["Bounded LRU Auth Cache (Zeroizing DEKs, short TTL)"]
    Core["Elyvienne Core (Centralized Authority)"]
    DB[("SQLite / PostgreSQL (Clients, Wrapped KEKs, Audit Logs)")]
    MasterKey["Elyvienne Master Key (Core-Only)"]

    Visitor -- "HTTPS" --> Nginx
    Nginx -- "HTTP/1.1 (No Disk Temp Files)" --> Agent
    Agent -- "Read .enc Header & Chunks" --> Storage
    Agent <-- "Lookup / Store Short-Lived DEK" --> Cache
    Agent <-- "TLS 1.3 mTLS + Ed25519 + X25519" --> Core
    Core <--> DB
    Core --- MasterKey
```

---

## 3. Runtime Decryption & Authorization Flow

```mermaid
sequenceDiagram
    autonumber
    actor V as Visitor
    participant N as Nginx
    participant A as Elyvienne Agent
    participant S as Storage (.enc)
    participant C as Elyvienne Core

    V->>N: GET /index.html
    N->>A: Forward HTTP GET
    A->>S: Resolve path & read ELVN v1 Header
    Note over A: Check bounded short-lived LRU cache
    alt Cache Miss
        A->>A: Generate ephemeral X25519 keypair + request_id
        A->>C: POST /api/v1/decrypt/authorize (mTLS + Ed25519 Sig)
        C->>C: Verify mTLS fingerprint, replay window, Ed25519 sig, client & key status
        C->>C: Unwrap KEK (MasterKey) -> Unwrap DEK (KEK)
        C->>C: Re-wrap DEK via X25519 + HKDF-SHA-256 + AES-256-KW
        C-->>A: 200 OK (Signed response + transport_wrapped_dek)
        A->>A: Verify Core Ed25519 sig & unwrap DEK into Zeroizing buffer
    end
    A->>S: Read encrypted chunk 0..N
    A->>A: Verify AEAD tag & decrypt chunk in memory
    A-->>N: Stream verified plaintext (Cache-Control: no-store)
    N-->>V: HTTPS 200 OK (Plaintext Response)
```

---

## 4. Cryptographic Key Hierarchy & Primitives

```mermaid
flowchart TD
    MK["Elyvienne Master Key (256-bit, Core-only)"]
    KEK["Client Key Encryption Key — KEK (256-bit, versioned per client)"]
    DEK["Resource Data Encryption Key — DEK (256-bit, random per file)"]
    ENC["Encrypted Resource Chunks (.enc body)"]

    MK -- "AES-256-KW (RFC 3394)" --> KEK
    KEK -- "AES-256-KW (stored in .enc header)" --> DEK
    DEK -- "AES-256-GCM / ChaCha20-Poly1305" --> ENC
```

| Purpose | Standard / Algorithm | Crate |
|---|---|---|
| Chunk AEAD Encryption | `AES-256-GCM` (primary), `ChaCha20-Poly1305` (alt) | `aes-gcm`, `chacha20poly1305` |
| Envelope & Transport Key Wrapping | `AES-256-KW` (RFC 3394) | `aes-kw` |
| Transport Key Agreement | Ephemeral `X25519` + `HKDF-SHA-256` | `x25519-dalek`, `hkdf`, `sha2` |
| Request / Response Signatures | `Ed25519` | `ed25519-dalek` |
| Transport Security | `TLS 1.3` with Mutual TLS (mTLS) | `rustls`, `tokio-rustls`, `reqwest` |
| Memory Hygiene | Automatic scrubbing on drop | `zeroize` |

---

## 5. Client & Key Lifecycle

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: POST /api/v1/clients (KEK v1 ACTIVE)
    ACTIVE --> SUSPENDED: PATCH status (SUSPENDED)
    SUSPENDED --> ACTIVE: PATCH status (ACTIVE)
    ACTIVE --> EXPIRED: expires_at reached / PATCH
    EXPIRED --> ACTIVE: Renewed
    ACTIVE --> REVOKED: POST /revoke (Permanent)
    SUSPENDED --> REVOKED: POST /revoke (Permanent)
    EXPIRED --> REVOKED: POST /revoke (Permanent)
    REVOKED --> [*]: All keys REVOKED (Cannot reactivate)
```

During **Key Rotation** (`POST /api/v1/clients/{client_id}/keys/rotate`):
- **Normal (`emergency: false`):** Previous `ACTIVE` KEK transitions to `DECRYPT_ONLY` so existing `.enc` files keep serving without downtime while new deployments use `key_version + 1`.
- **Emergency (`emergency: true`):** Previous `ACTIVE` KEK immediately transitions to `REVOKED`, rejecting all `.enc` files encrypted with that version (`403 KEY_REVOKED`).

---

## 6. Encrypted File Format (`ELVN` v1 `.enc`)

Every `.enc` file consists of a big-endian binary header followed by $N = \max(1, \lceil \text{plaintext\_size} / \text{chunk\_size} \rceil)$ authenticated chunks:

| Offset | Field | Size | Description |
|---|---|---|---|
| `0` | `magic` | 4 B | `b"ELVN"` (`0x454C564E`) |
| `4` | `format_version` | 1 B | `0x01` |
| `5` | `algorithm_id` | 1 B | `0x01` (AES-256-GCM) or `0x02` (ChaCha20-Poly1305) |
| `6` | `flags` | 2 B | Reserved (`0x0000`) |
| `8` | `key_version` | 4 B | Client KEK version (`>= 1`) |
| `12` | `chunk_size` | 4 B | Default `65536` (valid `4096..=4194304`) |
| `16` | `plaintext_size` | 8 B | Exact unencrypted file size in bytes |
| `24` | `base_nonce` | 12 B | CSPRNG 96-bit base nonce |
| `36..` | `client_id`, `resource_id`, `content_type` | `u16` + UTF-8 | Length-prefixed metadata |
| `..` | `wrapped_dek` | `u16` + 40 B | Resource DEK wrapped by Client KEK (`AES-256-KW`) |

- **Per-Chunk Nonce:** `base_nonce[0..4] || (base_nonce[4..12] XOR chunk_index_be)`
- **Per-Chunk AAD (41 bytes):** `SHA-256(raw_header_bytes) || chunk_index_be || is_final` — prevents header tampering, chunk reordering, deletion, and truncation.
- **O(1) Range Offset:** `header_len + chunk_index * (chunk_size + 16)`

---

## 7. Workspace & SDK Structure

| Component | Role |
|---|---|
| [`crates/elyvienne-common`](./crates/elyvienne-common) | Shared domain enums (`ClientStatus`, `KeyStatus`, `Algorithm`, `AdminRole`) and API v1/v2 DTOs |
| [`crates/elyvienne-crypto`](./crates/elyvienne-crypto) | `ELVN` v1 encoder/decoder, envelope wrapping, chunked AEAD engine, range decryptor, canonical signing |
| [`crates/elyvienne-cli`](./crates/elyvienne-cli) | CLI utility (`keygen`, `encrypt`, `reencrypt`, `inspect`, `verify`, `--zip`) |
| [`crates/elyvienne-core`](./crates/elyvienne-core) | Centralized Core server (`axum`, `sqlx` SQLite/PostgreSQL, `rustls` TLS 1.3 mTLS, RBAC, Vault Transit KMS, Redis Pub/Sub) |
| [`crates/elyvienne-agent`](./crates/elyvienne-agent) | Edge reverse-proxy gateway (`axum`, `reqwest` mTLS, bounded LRU cache, SSE revocation, `Range` support) |
| [`crates/elyvienne-ffi`](./crates/elyvienne-ffi) | C-ABI shared library (`libelyvienne_ffi`) + `include/elyvienne.h` for cross-language native bindings |
| [`crates/elyvienne-fuse`](./crates/elyvienne-fuse) | Read-only virtual filesystem (`--features linux-fuse`) for transparent on-demand decryption |
| [`sdks/python`](./sdks/python) | Python SDK (`ctypes` FFI, `sys.meta_path` import hook, FastAPI/Starlette ASGI & Django/Flask WSGI) |
| [`sdks/node`](./sdks/node) | Zero-dependency Node.js ESM SDK (`module.register` loader, Express/Connect/Next.js middleware) |
| [`sdks/php`](./sdks/php) | PHP 8.2+ SDK (`ext-ffi`, `elyvienne://` stream wrapper, Laravel middleware & service provider) |
| [`sdks/go`](./sdks/go) | Pure Go SDK (zero CGO `ELVN` v1 + `net/http` / Gin middleware) |

---

## 8. API Reference (Elyvienne Core)

| Method & Path | Auth / RBAC | Purpose |
|---|---|---|
| `GET /healthz` | Public | Health check |
| `GET /dashboard` | Public UI (Token Gate) | Embedded Web Administrative Dashboard |
| `POST /api/v1/agent/authenticate` | mTLS + Ed25519 | Verify Agent identity & client status |
| `GET /api/v1/agent/events` | mTLS + Ed25519 | Real-time SSE revocation & suspension stream |
| `POST /api/v1/decrypt/authorize` | mTLS + Ed25519 | Authorize resource & return ephemerally wrapped DEK |
| `GET /api/v1/admin/overview` | `VIEWER` | Dashboard KPI metrics & counts |
| `GET /api/v1/admin/metrics` | `VIEWER` | Prometheus metrics (`elyvienne_core_*`) |
| `GET /api/v1/clients` | `VIEWER` | List all registered clients |
| `POST /api/v1/clients` | `OPERATOR` | Register client & provision KEK v1 |
| `GET /api/v1/clients/{client_id}/keys` | `VIEWER` | List client key versions (metadata only) |
| `GET /api/v1/clients/{client_id}/status` | `VIEWER` | Query client status & active key version |
| `PATCH /api/v1/clients/{client_id}/status` | `OPERATOR` (`SECURITY_ADMIN` for `REVOKED`) | Update status (`ACTIVE`, `SUSPENDED`, `EXPIRED`) |
| `PATCH /api/v1/clients/{client_id}/credentials` | `OPERATOR` | Rotate client mTLS fingerprint, Ed25519 key, or expiry |
| `POST /api/v1/clients/{client_id}/keys/rotate` | `OPERATOR` | Rotate client KEK (normal or emergency) |
| `POST /api/v1/clients/{client_id}/keys/export` | `SECURITY_ADMIN` | Export client KEK hex for CLI encryption |
| `POST /api/v1/clients/{client_id}/revoke` | `SECURITY_ADMIN` | Permanently revoke client & all keys |
| `GET /api/v1/authorizations` | `VIEWER` | List decryption authorization decisions |
| `GET /api/v1/audit-logs` | `VIEWER` | Query security audit logs |
| `GET /api/v1/admin/users` | `SECURITY_ADMIN` | List RBAC admin users |
| `POST /api/v1/admin/users` | `SECURITY_ADMIN` | Provision RBAC admin user & API token |
| `POST /api/v1/admin/users/{user_id}/deactivate` | `SECURITY_ADMIN` | Deactivate an RBAC admin user |

---

## 9. Quickstart

### Build & Run Tests

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### CLI Workflow

```bash
# 1. Generate keys
cargo run -p elyvienne-cli -- keygen --kind master
cargo run -p elyvienne-cli -- keygen --kind kek
cargo run -p elyvienne-cli -- keygen --kind ed25519

# 2. Encrypt a website directory into .enc files (or add --zip to bundle into a .zip archive)
cargo run -p elyvienne-cli -- encrypt \
  --input ./dist \
  --output /var/www/elyvienne-enc \
  --client-id client_123 \
  --kek-hex "<CLIENT_KEK_HEX>"

cargo run -p elyvienne-cli -- encrypt \
  --input ./dist \
  --output ./site-encrypted.zip \
  --client-id client_123 \
  --kek-hex "<CLIENT_KEK_HEX>" \
  --zip

# 3. Inspect metadata without decrypting
cargo run -p elyvienne-cli -- inspect --input /var/www/elyvienne-enc/index.html.enc

# 4. Verify integrity in memory (no plaintext written to disk)
cargo run -p elyvienne-cli -- verify --input /var/www/elyvienne-enc/index.html.enc --kek-hex "<CLIENT_KEK_HEX>"
```

### Environment Variables

| Component | Variables |
|---|---|
| **Core** (`elyvienne-core`) | `ELYVIENNE_CORE_BIND` (`0.0.0.0:8443`), `ELYVIENNE_DATABASE_URL`, `ELYVIENNE_MASTER_KEY_HEX`, `ELYVIENNE_CORE_SIGNING_KEY_HEX`, `ELYVIENNE_ADMIN_TOKEN`, `ELYVIENNE_AUTH_LEASE_SECS` (`30`), `ELYVIENNE_TLS_CA_CERT`, `ELYVIENNE_TLS_SERVER_CERT`, `ELYVIENNE_TLS_SERVER_KEY` |
| **Agent** (`elyvienne-agent`) | `ELYVIENNE_AGENT_BIND` (`127.0.0.1:8080`), `ELYVIENNE_CLIENT_ID`, `ELYVIENNE_STORAGE_ROOT`, `ELYVIENNE_CORE_URL`, `ELYVIENNE_AGENT_SIGNING_KEY_HEX`, `ELYVIENNE_CORE_PUBLIC_KEY_HEX`, `ELYVIENNE_CORE_TIMEOUT_MS` (`5000`), `ELYVIENNE_CACHE_TTL_SECS` (`15`), `ELYVIENNE_TLS_CA_CERT`, `ELYVIENNE_TLS_CLIENT_IDENTITY_PEM` |

### Production Deployment Templates

- **Deployment Guide:** [deploy/DEPLOYMENT.md](./deploy/DEPLOYMENT.md)
- **Docker & Compose:** [deploy/Dockerfile](./deploy/Dockerfile), [deploy/docker-compose.yml](./deploy/docker-compose.yml)
- **Nginx Reverse Proxy:** [deploy/nginx/elyvienne.conf](./deploy/nginx/elyvienne.conf)
- **Systemd Units:** [deploy/systemd/elyvienne-core.service](./deploy/systemd/elyvienne-core.service), [deploy/systemd/elyvienne-agent.service](./deploy/systemd/elyvienne-agent.service)
- **Agent Prometheus Metrics:** `GET /metrics` on the Agent listener

---

## 10. Failure Handling (Fail-Closed Matrix)

| Scenario | Behavior |
|---|---|
| Core unreachable / timeout | Agent returns `503 Service Unavailable` (never serves expired cache) |
| Client `SUSPENDED` / `REVOKED` / `EXPIRED` | Core returns `403`, Agent fails closed with `403` |
| Replay `request_id` or clock skew > 30s | Core rejects with `401 REPLAY_DETECTED` / `TIMESTAMP_OUT_OF_WINDOW` |
| mTLS cert mismatch | Core rejects with `401 MTLS_IDENTITY_MISMATCH` |
| Corrupted `.enc` or invalid AEAD tag | Agent returns `500`, zero plaintext released |
| Path traversal (`..`, `\`, `\0`) | Agent rejects with `400 Bad Request` |

---

## 11. Roadmap

- [x] **Phase 1:** Cryptographic Foundation (`ELVN` v1 `.enc`, envelope encryption, CLI, unit tests)
- [x] **Phase 2:** Elyvienne Core (SQLite, mTLS TLS 1.3, replay protection, rotation, revocation, audit logs)
- [x] **Phase 3:** Elyvienne Agent (in-memory streaming, `Range`/`HEAD`, LRU cache, fail-closed)
- [x] **Phase 4:** Nginx Integration & TLS 1.3 mTLS End-to-End Verification
- [x] **Phase 5:** Web Administrative Dashboard (`/dashboard` + Admin Read APIs)
- [x] **Phase 6:** Production Readiness (Prometheus metrics, graceful shutdown, load & failure-recovery tests, Docker, CI, deployment & security docs)
- [x] **Phase 7:** Security Hardening (anti file-swap, bounded replay cache, per-client rate limiting, mTLS + Dashboard compatibility)
- [x] **Phase 8:** Real-Time Revocation Push (SSE stream) & Single-Flight Cache Coalescing
- [x] **Phase 9:** Client Credential Rotation, SPA Fallback & CLI `reencrypt` / `--core-url`
- [x] **Phase 10:** Dashboard UX Enhancements (pagination, auto-refresh, live metrics, credentials modal) & PostgreSQL DDL
- [x] **v2.0 Phase 1:** `elyvienne-ffi` C-ABI Engine (`libelyvienne_ffi` + `elyvienne.h`)
- [x] **v2.0 Phase 2:** Python SDK (`sys.meta_path`, ASGI/WSGI) & Node.js SDK (ESM loader, Express/Next.js)
- [x] **v2.0 Phase 3:** PHP SDK (`ext-ffi`, `elyvienne://`, Laravel) & Pure Go SDK (`ELVN` v1 + `net/http` / Gin)
- [x] **v2.0 Phase 4:** `elyvienne-fuse` Read-Only Virtual Filesystem (`--features linux-fuse`)
- [x] **v2.0 Phase 5:** Enterprise Core v2.0 (Multi-Admin RBAC, Vault Transit KMS, Redis Pub/Sub Bus)

---

## 12. License

This project is licensed under the **MIT License** — see the [LICENSE](./LICENSE) file for details.
