# Elyvienne v2.0+ Future Roadmap

**v1.0.0** establishes the complete cryptographic foundation, Core authority, Edge Agent gateway, Web Dashboard, CLI tooling, and production deployment templates. The next major iterations (**v2.0+**) can build cleanly on top of the v1 API and `ELVN` format:

---

## 1. Multi-Language Client SDKs
Using the canonical Ed25519 signing specification and X25519 + HKDF-SHA-256 + AES-256-KW protocol documented in [API_REFERENCE.md](./API_REFERENCE.md):
- **TypeScript / Node.js SDK** (`@elyvienne/sdk`)
- **Python SDK** (`elyvienne-sdk`)
- **Go SDK** (`github.com/AlulCode45/elyvienne-go`)

Allows backend services in any language to protect private documents, templates, or configuration payloads with centralized Elyvienne Core authorization and instant kill-switch revocation.

## 2. Native PostgreSQL Runtime & High-Availability Clustering
- Add runtime database backend switching (`SQLite` vs `PostgreSQL` via `sqlx::AnyPool` or feature-gated `PgPool`) using the existing schema in [crates/elyvienne-core/migrations_pg/0001_initial.sql](../crates/elyvienne-core/migrations_pg/0001_initial.sql).
- Replace Core's in-memory `ReplayCache`, `RateLimiter`, and `broadcast` SSE bus with Redis / PostgreSQL `LISTEN/NOTIFY` for multi-instance horizontal scaling.

## 3. Enterprise KMS / HSM Master Key Providers
- Integrate `MasterKey` wrapping with AWS KMS, GCP Cloud KMS, HashiCorp Vault Transit, or PKCS#11 HSMs so raw Master Key bytes never reside in process environment variables.

## 4. Multi-Admin RBAC & OIDC Authentication
- Upgrade the Web Administrative Dashboard from a single shared `ELYVIENNE_ADMIN_TOKEN` to role-based access control (`Viewer`, `Operator`, `SecurityAdmin`) backed by OIDC/SSO.

## 5. Direct `.zip` Serving & Optional Runtime Execution Research
- **Agent Direct `.zip` Serving:** Allow `elyvienne-agent` to mount/serve `.enc` entries directly from a `.zip` archive without extracting to disk.
- **Linux FUSE / `memfd` Exploration:** Optional v2.x module for organizations requiring centralized kill-switch protection over server-side runtimes (PHP-FPM, Python, Node SSR).
