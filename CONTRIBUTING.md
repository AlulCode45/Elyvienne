# Contributing to Elyvienne

Thank you for contributing to **Elyvienne**! This project is licensed under the [MIT License](./LICENSE).

## Development Prerequisites

- **Rust Toolchain:** Stable Rust (Edition 2024, `rustc >= 1.85`), `rustfmt`, and `clippy`.
- **SQLite:** Bundled automatically via `sqlx` (`libsqlite3-sys`).

## Workspace Layout

```text
crates/
├── elyvienne-common   # Shared domain types, API v1 DTOs (no crypto/I/O)
├── elyvienne-crypto   # ELVN v1 format, AEAD engine, envelope wrapping, signing, zeroize
├── elyvienne-cli      # CLI binary (`elyvienne`)
├── elyvienne-core     # Centralized authority & embedded Web Dashboard (`elyvienne-core`)
└── elyvienne-agent    # Edge in-memory decryption gateway (`elyvienne-agent`)
```

## Security & Code Quality Rules

1. **No Custom Cryptography:** Use audited RustCrypto / `dalek-cryptography` crates only.
2. **Fail-Closed Always:** Never release unauthenticated plaintext or fall back to expired authorization leases on Core/network errors.
3. **No Plaintext on Disk:** `elyvienne-agent` and `elyvienne verify` / `reencrypt` must never write decrypted plaintext to temporary or persistent files.
4. **Memory & Log Hygiene:** Wrap key material and plaintext buffers in `zeroize::Zeroizing`, and never log Master Keys, KEKs, DEKs, private keys, or decrypted payloads.

## Verification Checklist

Every pull request must pass all three checks with zero warnings:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
