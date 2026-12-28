# Changelog

All notable changes to **Elyvienne** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-28

### Added

#### Cryptographic Foundation (`elyvienne-common`, `elyvienne-crypto`)
- `ELVN` v1 big-endian `.enc` binary format with strict header bounds validation (`magic`, `format_version`, `algorithm_id`, `key_version`, `chunk_size`, `plaintext_size`, `base_nonce`, `client_id`, `resource_id`, `content_type`, `wrapped_dek`).
- Chunked AEAD encryption & in-memory decryption engine supporting **AES-256-GCM** (primary) and **ChaCha20-Poly1305** (alternative).
- Per-chunk nonce derivation and 41-byte AAD (`SHA-256(raw_header) || chunk_index || is_final`) preventing header tampering, chunk reordering, deletion, and truncation.
- $O(1)$ byte-offset seeking (`InMemoryDecryptor::decrypt_range`) for HTTP `206 Partial Content` requests.
- Three-tier envelope encryption (**MasterKey → ClientKek → DataEncryptionKey**) via `AES-256-KW` (RFC 3394).
- Ephemeral `X25519` + `HKDF-SHA-256` + `AES-256-KW` transport key wrapping for Core → Agent DEK delivery.
- `Ed25519` canonical request/response signing and `zeroize::Zeroizing` memory scrubbing.

#### Centralized Authority (`elyvienne-core`)
- Axum HTTP server with **TLS 1.3 Mutual TLS (`rustls`)** using `.allow_unauthenticated()` so browser access to `/dashboard` & `/healthz` coexists with strict mTLS enforcement on Agent endpoints.
- SQLite (`sqlx`) storage with WAL mode, foreign keys, and embedded migrations (`clients`, `client_keys`, `authorizations`, `audit_logs`), plus PostgreSQL HA DDL (`migrations_pg/0001_initial.sql`).
- Bounded `ReplayCache` (`±30s` timestamp skew, `60s` TTL, `100_000` max entries) and per-client fixed-window `RateLimiter` (`ELYVIENNE_RATE_LIMIT_PER_MIN`).
- Client lifecycle (`ACTIVE`, `SUSPENDED`, `EXPIRED`, permanent `REVOKED`), zero-downtime & emergency KEK rotation, KEK export (`POST /api/v1/clients/{id}/keys/export`), and client credential rotation (`PATCH /api/v1/clients/{id}/credentials`).
- Real-time revocation broadcast via Server-Sent Events (`GET /api/v1/agent/events`).
- Embedded zero-dependency **Web Administrative Dashboard** (`/dashboard`) with Bearer token gate, KPI overview, live Prometheus counter strip, client/key/credential management, and paginated Authorization & Audit Log tables.
- Prometheus metrics endpoint (`GET /api/v1/admin/metrics`) and graceful shutdown (`ctrl_c`).

#### Edge Decryption Gateway (`elyvienne-agent`)
- Reverse-proxy gateway behind Nginx decrypting `.enc` resources strictly in memory with zero plaintext written to disk.
- Path traversal protection (`..`, `\0`, `\`, canonical prefix check), anti file-swap verification (`header.resource_id == normalized_id`), and optional `ELYVIENNE_SPA_FALLBACK` for client-side routing.
- Bounded LRU `AuthCache` with `SingleFlight` per-key coalescing (anti-thundering-herd) and background SSE revocation listener (`spawn_revocation_listener`) for instant cache invalidation.
- Fail-closed posture (`403`, `500`, `503`), `GET`/`HEAD`/`Range` support, `Cache-Control: no-store`, Prometheus `/metrics`, and graceful shutdown.

#### CLI & Deployment (`elyvienne-cli`, `deploy/`, `.github/`)
- `elyvienne` CLI with `keygen`, `encrypt` (supporting `--kek-hex` or auto-export via `--core-url` + `--admin-token`, plus `--zip` archive bundling), `reencrypt` (in-memory key-version migration with optional `--zip`), `inspect`, and `verify`.
- Reference Nginx config (`proxy_buffering off; proxy_max_temp_file_size 0;`), hardened systemd units, multi-stage `Dockerfile`, `docker-compose.yml`, GitHub Actions CI, and comprehensive `docs/`.
