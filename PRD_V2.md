# Elyvienne v2.0 — Product Requirements Document (PRD)

**Project Name:** Elyvienne  
**Document:** `PRD_V2.md`  
**Version:** 2.0.0-draft  
**Baseline:** [Elyvienne v1.0.0](./PRD.md) (`ELVN` v1, Core mTLS + Ed25519 + X25519, SSE Revocation, Edge Agent)  
**Category:** Universal Cryptographic Authorization, Runtime Protection & Multi-Language SDKs

---

## 1. Vision & Evolution (v1.0 → v2.0)

**Elyvienne v1.0.0** protects static websites and SPAs (HTML, CSS, JS, React, Vue, Vite, Astro) behind Nginx using an in-memory HTTP decryption gateway (`elyvienne-agent`).

**Elyvienne v2.0** expands this foundation into a **universal cryptographic runtime & multi-language SDK platform**, enabling organizations to protect source files, templates, configurations, and server-side application code across **all popular programming languages and frameworks** — while keeping **Elyvienne Core** as the single centralized authority and remote kill-switch.

> **Core Philosophy:** *Nothing Revealed or Executed Without Authorization.*

---

## 2. Target Languages & Frameworks Matrix

| Ecosystem | Popular Frameworks | v2.0 Protection Mechanism | Zero Disk Plaintext |
|---|---|---|---|
| **Frontend / SPA** | React, Vue, Vite, Angular, Svelte, Astro | `elyvienne-agent` + Nginx *(v1.0)* | Yes |
| **JavaScript / TypeScript** | Node.js, Express, Fastify, NestJS, Next.js SSR | `@elyvienne/node` (NAPI-RS ESM/CJS loader + middleware) & `elyvienne-fuse` | Yes |
| **Python** | Django, FastAPI, Flask | `elyvienne-py` (PyO3 `sys.meta_path` hook + ASGI/WSGI middleware) & `elyvienne-fuse` | Yes |
| **Go** | Gin, Fiber, Echo, `net/http` | `elyvienne-go` (Native SDK + HTTP middleware) & `elyvienne-fuse` | Yes |
| **PHP** | Laravel, Symfony, WordPress, Native PHP | `elyvienne-fuse` (full PHP-FPM execution) + `elyvienne-php` (`elyvienne://` stream wrapper) | Yes |
| **Java / Ruby / .NET** | Spring Boot, Ruby on Rails, ASP.NET Core | `elyvienne-fuse` (Linux virtual filesystem) + Core REST/mTLS API | Yes |

---

## 3. Four Core Pillars of v2.0

### Pillar 1 — `elyvienne-ffi` (Shared Rust Engine)
A single audited Rust library (`cdylib` + `staticlib`) exposing `elyvienne-crypto` and Core client orchestration (`SingleFlight`, `AuthCache`, TLS 1.3 mTLS, SSE revocation listener) over a C-compatible ABI. Language SDKs bind to this engine rather than reimplementing cryptography.

### Pillar 2 — Native Runtime Loaders & Framework SDKs
- **Node.js / TypeScript (`@elyvienne/node`):** Transparently loads `.js.enc` / `.mjs.enc` modules in memory via `module.register` / CJS hooks, plus middleware for Express, Fastify, NestJS, and Next.js SSR.
- **Python (`elyvienne-py`):** Custom `MetaPathFinder` + `Loader` executing `.py.enc` bytecode/source in memory without writing `.py` or `.pyc` to disk, plus FastAPI/Django middleware.
- **Go (`elyvienne-go`):** Pure-Go `ELVN` v1 reader + Core mTLS client for decrypting templates, configs, and protected assets in `net/http`, Gin, and Fiber.
- **PHP (`elyvienne-php`):** Composer package with `elyvienne://` stream wrapper and Laravel ServiceProvider for encrypted views, configs, and assets.

### Pillar 3 — Universal In-Memory Virtual Filesystem (`elyvienne-fuse`)
For server-side runtimes that cannot easily use custom loaders (e.g., **PHP-FPM / Laravel / WordPress**, **Java**, **Ruby**, **Next.js SSR**):
- Encrypted `.enc` files live on disk (`/var/elyvienne/enc/`).
- `elyvienne-fuse` mounts a read-only virtual directory in RAM (`/mnt/elyvienne/app/`) on Linux.
- Runtime processes read normal paths (`/mnt/elyvienne/app/app/Http/Controllers/...`); `elyvienne-fuse` authorizes via Core, decrypts chunks in memory, and returns plaintext bytes without ever touching disk.
- Revoking or suspending the client immediately triggers `EACCES` (*Permission Denied*) on subsequent reads.

### Pillar 4 — Enterprise Core v2.0 (HA, KMS & RBAC)
- **PostgreSQL Runtime + Redis:** Multi-instance high-availability Core clustering using PostgreSQL (`sqlx`) and Redis for distributed `ReplayCache`, `RateLimiter`, and Pub/Sub revocation fan-out.
- **KMS / HSM Master Key Providers:** Pluggable `MasterKeyProvider` supporting AWS KMS, GCP Cloud KMS, and HashiCorp Vault Transit.
- **Multi-Admin RBAC & OIDC:** Role-based Dashboard access (`Viewer`, `Operator`, `SecurityAdmin`) backed by OIDC/SSO.

---

## 4. Security Boundaries & Honest Threat Model

Elyvienne v2.0 guarantees:
1. **At-Rest Secrecy:** Source code and assets on disk remain encrypted (`.enc`), preventing casual disk/backup/snapshot leakage.
2. **Fail-Closed Remote Kill-Switch:** Suspending or revoking a client in Core immediately blocks new decryptions across all Agents, SDKs, and FUSE mounts.
3. **Zero Disk Plaintext:** Neither `elyvienne-fuse` nor language loaders write decrypted source files to disk.

**Honest Boundary:** Once plaintext is loaded into a target runtime's process memory (e.g., PHP-FPM, JVM, Node V8), an attacker with `root` privileges on that host can inspect process memory. Therefore, v2.0 runtime protection serves as **at-rest protection + centralized remote licensing/kill-switch**, not DRM against a compromised `root` host.

---

## 5. Phased Implementation Roadmap (v2.0)

| Phase | Scope | Key Deliverables |
|---|---|---|
| **v2 Phase 1** | `elyvienne-ffi` Foundation | C-ABI opaque handle, `Zeroizing` buffer API, `cbindgen` header, C integration tests |
| **v2 Phase 2** | Node.js & Python SDKs | `@elyvienne/node` (NAPI-RS + ESM/CJS loader + Express/Next.js) & `elyvienne-py` (PyO3 + FastAPI/Django) |
| **v2 Phase 3** | Go & PHP SDKs | `elyvienne-go` (Gin/Fiber/net/http) & `elyvienne-php` (`elyvienne://` + Laravel ServiceProvider) |
| **v2 Phase 4** | `elyvienne-fuse` Virtual FS | Linux FUSE read-only mount, inode mapping, range decryption, Laravel/WordPress E2E test |
| **v2 Phase 5** | Enterprise Core v2.0 | PostgreSQL runtime, Redis distributed cache/SSE, AWS KMS/Vault, Multi-Admin RBAC & OIDC |

---

## 6. Success Criteria

1. A Laravel (PHP) and Next.js SSR application run directly from `.enc` files via `elyvienne-fuse` with zero plaintext files on disk.
2. A FastAPI (Python) and Express (Node.js) service load encrypted `.py.enc` / `.js.enc` modules in memory via `elyvienne-py` and `@elyvienne/node`.
3. Suspending a client in Core Dashboard halts new module/file reads across all connected runtimes within `< 1 second` via SSE push.
4. Multi-instance Core cluster runs behind a load balancer using PostgreSQL + Redis with zero split-brain replay acceptance.
