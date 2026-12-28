# Elyvienne v2.0 — Technical Architecture & Specification

**Document:** `TECH_SPEC_V2.md`  
**Version:** 2.0.0-draft  
**Reference:** [PRD_V2.md](./PRD_V2.md), [TECH_SPEC.md](./TECH_SPEC.md)

---

## 1. Monorepo Layout (v2.0)

```text
Elyvienne/
├── crates/
│   ├── elyvienne-common/       # Shared domain & API DTOs (v1 + v2 RBAC)
│   ├── elyvienne-crypto/       # ELVN v1 format, AEAD, envelope wrapping, signing
│   ├── elyvienne-cli/          # CLI (encrypt, reencrypt, --zip, inspect, verify)
│   ├── elyvienne-core/         # Authority server (SQLite/PostgreSQL, Redis, KMS, RBAC)
│   ├── elyvienne-agent/        # Nginx HTTP reverse-proxy decryption gateway
│   ├── elyvienne-ffi/          # C-ABI shared library wrapping crypto + Core client
│   └── elyvienne-fuse/         # Linux FUSE in-memory virtual filesystem
└── sdks/
    ├── node/                   # @elyvienne/node (NAPI-RS + ESM/CJS loader + middleware)
    ├── python/                 # elyvienne-py (PyO3 + sys.meta_path hook + FastAPI/Django)
    ├── go/                     # elyvienne-go (Pure Go ELVN v1 + Core mTLS + Gin/Fiber)
    └── php/                    # elyvienne-php (Composer + elyvienne:// + Laravel)
```

---

## 2. `elyvienne-ffi` (C-ABI Engine)

`crates/elyvienne-ffi` compiles to `libelyvienne_ffi.so` / `.dylib` / `.dll` with a generated `elyvienne.h` header (`cbindgen`).

### Core C-ABI Surface

```c
typedef struct ElyvienneClient ElyvienneClient;

typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
} ElyvienneBuffer;

int32_t elyvienne_client_new(const char* config_json, ElyvienneClient** out_client);
int32_t elyvienne_decrypt_file(
    const ElyvienneClient* client,
    const char* enc_path,
    const char* expected_resource_id,
    ElyvienneBuffer* out_plaintext
);
void elyvienne_buffer_free(ElyvienneBuffer buf); // Zeroizes before deallocation
void elyvienne_client_free(ElyvienneClient* client);
```

- Internally spawns a background `tokio` runtime managing `CoreClient`, `AuthCache` (`Zeroizing` DEKs), `SingleFlight`, and `spawn_revocation_listener` (SSE).
- `elyvienne_buffer_free` explicitly calls `zeroize::Zeroize` on the slice before freeing memory.

---

## 3. Runtime Loaders & Framework SDK Internals

### 3.1. Node.js / TypeScript (`@elyvienne/node`)
- **Native Binding:** Built with `napi-rs` directly over `elyvienne-crypto` + `CoreClient`.
- **ESM Loader (`node --import @elyvienne/node/register`):** Registers a `module.register` hook that intercepts `.enc` / `.js.enc` / `.mjs.enc` imports, calls `decryptFile()` in memory, and returns `{ format: 'module', source: plaintextBuffer, shortCircuit: true }`.
- **CJS Hook:** Wraps `Module._extensions['.js.enc']` for legacy CommonJS apps.
- **Framework Middleware:** Express / Fastify / NestJS / Next.js middleware for serving encrypted templates, configs, or private downloads.

### 3.2. Python (`elyvienne-py`)
- **Native Binding:** Built with `pyo3` + `maturin`.
- **Import Hook (`elyvienne.install_hook(enc_root)`):** Appends `ElyvienneFinder(MetaPathFinder)` to `sys.meta_path`. When importing module `foo.bar`, it checks for `<enc_root>/foo/bar.py.enc`, decrypts in memory, compiles via `compile(source, filename, 'exec')` with `dont_inherit=True`, and executes into `module.__dict__` without emitting `.pyc` files (`sys.dont_write_bytecode = True`).
- **Framework Integration:** ASGI middleware for **FastAPI/Starlette** and WSGI middleware/storage backend for **Django/Flask**.

### 3.3. Go (`elyvienne-go`)
- Implemented in pure Go (`crypto/aes`, `crypto/cipher`, `golang.org/x/crypto/chacha20poly1305`, `hkdf`, `curve25519`, `ed25519`) following the exact `ELVN` v1 and [API_REFERENCE.md](./docs/API_REFERENCE.md) specifications — zero CGO required.
- Includes `net/http`, **Gin**, and **Fiber** middleware + `http.FileSystem` adapter (`elyvienne.NewFS(...)`).

### 3.4. PHP (`elyvienne-php`)
- **Stream Wrapper:** Registers `elyvienne://` via `stream_wrapper_register('elyvienne', ElyvienneStreamWrapper::class)` using PHP FFI (calling `libelyvienne_ffi`) or a local `elyvienne-agent` Unix/HTTP socket.
- **Laravel Integration:** `ElyvienneServiceProvider` configuring encrypted Blade view/asset resolution and middleware.

---

## 4. `elyvienne-fuse` (Universal Linux Virtual Filesystem)

- Built using `fuser` crate on Linux (`FUSE` read-only mount).
- **Startup:** Scans `ELYVIENNE_STORAGE_ROOT` for `*.enc` files, decodes only `EncHeader`s (never decrypting bodies), and builds an in-memory virtual inode tree stripping `.enc` suffixes.
- **Read Path (`Filesystem::read`):**
  1. Maps `ino` → `EncHeader` + `.enc` path.
  2. Acquires DEK via `SingleFlight` + `AuthCache` + `CoreClient` (with SSE revocation listener).
  3. Calls `InMemoryDecryptor::decrypt_range` for the exact `[offset, offset + size - 1]` requested by the kernel.
  4. On Core revocation (`403`) or outage (`503`), returns `-libc::EACCES` (*Permission Denied*) immediately.
- **Zero Disk Footprint:** Decrypted bytes exist only in kernel page-cache/process buffers; no plaintext file is ever written to the underlying filesystem.

---

## 5. Enterprise Core v2.0 Architecture

### 5.1. Storage & Distributed State Traits

```rust
#[async_trait]
pub trait CoreStore: Send + Sync {
    async fn create_client(&self, /* ... */) -> Result<(ClientRecord, KeyVersion), CoreError>;
    async fn get_client(&self, client_id: &str) -> Result<ClientRecord, CoreError>;
    // Implemented by SqliteStore (single-node) and PostgresStore (HA cluster)
}

#[async_trait]
pub trait RevocationBus: Send + Sync {
    async fn publish(&self, event: RevocationEvent) -> Result<(), CoreError>;
    fn subscribe(&self) -> BoxStream<'static, RevocationEvent>;
    // Implemented by InMemoryBroadcastBus and RedisPubSubBus
}
```

### 5.2. Pluggable `MasterKeyProvider`
- `EnvMasterKeyProvider`: 256-bit hex key in memory (v1.0 default).
- `AwsKmsProvider` / `VaultTransitProvider`: Uses Envelope Data Key caching or direct `Decrypt` calls over KEKs so raw Master Key material never enters Core RAM.

### 5.3. Multi-Admin RBAC & OIDC
- `users` table (`user_id`, `email`, `role IN ('VIEWER', 'OPERATOR', 'SECURITY_ADMIN')`, `oidc_subject`).
- Role enforcement: `VIEWER` (read overview/logs), `OPERATOR` (register/suspend/rotate), `SECURITY_ADMIN` (revoke, export KEK, manage admins).
