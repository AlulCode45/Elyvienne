# Elyvienne Architecture Reference (v1.0.0)

This document explains the internal architecture, cryptographic design, binary file format, and runtime invariants of **Elyvienne v1.0.0**.

---

## 1. End-to-End Topology

```mermaid
flowchart TB
    Visitor["Website Visitor (Browser)"]
    Nginx["Client Nginx Reverse Proxy (proxy_buffering off)"]
    Agent["Elyvienne Agent (127.0.0.1:8080)"]
    Storage[("Client Storage (.enc files only)")]
    SF["SingleFlight + Bounded LRU Cache (Zeroizing DEKs)"]
    Core["Elyvienne Core (Port 8443)"]
    DB[("SQLite / PostgreSQL")]
    MK["Elyvienne Master Key (Core-Only)"]

    Visitor -- "HTTPS" --> Nginx
    Nginx -- "HTTP/1.1 (No Disk Temp Files)" --> Agent
    Agent -- "Read ELVN v1 Header & Chunks" --> Storage
    Agent <-- "Coalesce & Cache" --> SF
    Agent <-- "TLS 1.3 mTLS + Ed25519 + X25519" --> Core
    Core -- "SSE /api/v1/agent/events (Instant Revocation)" --> Agent
    Core <--> DB
    Core --- MK
```

### Component Separation

| Component | Trust Boundary | Persistent State |
|---|---|---|
| **Elyvienne Core** | Trusted Authority | Holds Master Key in memory; stores Master-wrapped KEKs, client identities, authorizations, and audit logs in DB. |
| **Elyvienne Agent** | Untrusted / Edge Host | Holds only its own Ed25519 signing key & mTLS identity; reads `.enc` files; caches short-lived DEKs in `Zeroizing` RAM only. |
| **Nginx** | Edge HTTP Terminus | Terminates public HTTPS; `proxy_buffering off` and `proxy_max_temp_file_size 0` ensure zero plaintext hits disk temp files. |

---

## 2. Encrypted File Format (`ELVN` v1)

Every `.enc` file consists of a big-endian binary header followed by $N = \max(1, \lceil \text{plaintext\_size} / \text{chunk\_size} \rceil)$ AEAD chunks:

| Offset | Field | Type | Description |
|---|---|---|---|
| `0` | `magic` | `[u8; 4]` | `b"ELVN"` (`0x454C564E`) |
| `4` | `format_version` | `u8` | `0x01` |
| `5` | `algorithm_id` | `u8` | `0x01` = `AES-256-GCM`, `0x02` = `ChaCha20-Poly1305` |
| `6` | `flags` | `u16` | Reserved (`0x0000`) |
| `8` | `key_version` | `u32` | Client KEK version (`>= 1`) |
| `12` | `chunk_size` | `u32` | Default `65536` (valid `4096..=4194304`) |
| `16` | `plaintext_size` | `u64` | Exact unencrypted byte length |
| `24` | `base_nonce` | `[u8; 12]` | CSPRNG 96-bit base nonce |
| `36..` | `client_id`, `resource_id`, `content_type` | `u16` + UTF-8 | Length-prefixed metadata (`1..=128`, `1..=256`, `1..=128`) |
| `..` | `wrapped_dek` | `u16` + `[u8; 40]` | Per-file 256-bit DEK wrapped by Client KEK (`AES-256-KW`) |

### Chunk Framing & Integrity

- **Per-Chunk Nonce (12 bytes):** `base_nonce[0..4] || (base_nonce[4..12] XOR (chunk_index as u64).to_be_bytes())`
- **Per-Chunk AAD (41 bytes):** `SHA-256(raw_header_bytes) || (chunk_index as u64).to_be_bytes() || [is_final: u8]`
  - Prevents header tampering, chunk reordering, chunk deletion, and truncation.
  - Plaintext of chunk $i$ is never emitted until its 16-byte AEAD tag verifies.
- **$O(1)$ Range Seek:** Non-final chunks have fixed stride `chunk_size + 16`, so chunk $i$ starts at `header_len + i * (chunk_size + 16)`.

---

## 3. Envelope Key Hierarchy & Transport Wrapping

```mermaid
flowchart TD
    MK["MasterKey (256-bit, Core RAM/Env only)"]
    KEK["ClientKek (256-bit per client_id + key_version)"]
    DEK["DataEncryptionKey (256-bit random per file)"]
    TK["Transport KEK (ephemeral X25519 + HKDF-SHA-256)"]

    MK -- "AES-256-KW (stored in DB)" --> KEK
    KEK -- "AES-256-KW (stored in .enc header)" --> DEK
    DEK -- "AES-256-KW (in /decrypt/authorize response)" --> TK
```

### Transport Key Derivation

During `POST /api/v1/decrypt/authorize`:
1. Agent generates ephemeral X25519 keypair `(eph_sk, eph_pk)`.
2. Core unwraps `KEK` (with `MasterKey`), unwraps `DEK` (with `KEK`), generates Core ephemeral X25519 keypair, and computes `shared_secret`.
3. Both sides derive the 256-bit transport key:
   ```text
   salt = SHA-256(client_id || "|" || resource_id || "|" || request_id)
   transport_kek = HKDF-SHA-256(salt = salt, ikm = shared_secret, info = b"elyvienne-v1-dek-transport")
   ```
4. Core wraps `DEK` with `transport_kek` via `AES-256-KW` and signs the response with Core's `Ed25519` key.

---

## 4. Runtime Performance & Security Controls

- **Single-Flight Coalescing:** Concurrent cold-cache requests for the same `CacheKey` share a single per-key async mutex (`SingleFlight`), ensuring Core is called only once per key miss.
- **Real-Time SSE Revocation:** `Core` broadcasts `RevocationEvent` on `SUSPENDED`, `EXPIRED`, `REVOKED`, or `emergency` key rotation; `Agent` clears `AuthCache` within milliseconds.
- **Anti File-Swap:** Agent verifies `header.resource_id == normalized_request_path` (or `/index.html` when `ELYVIENNE_SPA_FALLBACK=true` for extensionless routes).
- **DoS & Replay Protection:** Core enforces a per-client fixed-window `RateLimiter` (`429`) and a bounded `ReplayCache` (`±30s` clock skew, `60s` TTL, `100_000` max entries).
