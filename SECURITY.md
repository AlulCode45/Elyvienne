# Security Policy — Elyvienne

## Cryptographic Standards

Elyvienne uses audited RustCrypto and `dalek-cryptography` implementations exclusively:

- **AEAD:** `AES-256-GCM` (primary) and `ChaCha20-Poly1305` (alternative)
- **Key Wrapping:** `AES-256-KW` (RFC 3394)
- **Transport Key Exchange:** Ephemeral `X25519` + `HKDF-SHA-256`
- **Signatures:** `Ed25519`
- **Transport:** `TLS 1.3` with Mutual TLS (`rustls`)
- **Memory Hygiene:** `zeroize::Zeroizing` for keys and plaintext chunk buffers

## Security Invariants

1. **Fail-Closed:** Core outages, timeouts, invalid signatures, replay attempts, suspended/revoked statuses, or AEAD tag failures never release plaintext.
2. **No Plaintext on Disk:** Elyvienne Agent decrypts exclusively in memory, and reference Nginx configs disable proxy disk buffering (`proxy_buffering off; proxy_max_temp_file_size 0;`).
3. **No Secrets in Logs:** Master Keys, KEKs, DEKs, and plaintext are excluded from `tracing` logs and `audit_logs`.

## Threat Model Boundaries

Elyvienne protects website source files at rest and enforces centralized runtime authorization. Once plaintext is delivered to a visitor's browser or processed on a compromised client host with root memory access, secrecy of already-delivered plaintext cannot be guaranteed.

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers rather than opening a public issue.
