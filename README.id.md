<p align="center">
  <img src="./docs/assets/elyvienne-logo.svg" alt="Logo Elyvienne" width="540" />
</p>

<p align="center">
  🌐 <a href="./README.md">English</a> · <strong>Bahasa Indonesia</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

# Elyvienne

> **Nothing Revealed Without Authorization.**

[![Release: v2.0.0](https://img.shields.io/badge/Release-v2.0.0-brightgreen.svg)](https://github.com/AlulCode45/Elyvienne/releases/tag/v2.0.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](https://www.rust-lang.org/)
[![TLS](https://img.shields.io/badge/Transport-TLS%201.3%20mTLS-green.svg)](#3-alur-otorisasi--dekripsi-runtime)
[![Crypto](https://img.shields.io/badge/AEAD-AES--256--GCM%20%7C%20ChaCha20--Poly1305-purple.svg)](#6-format-file-terenkripsi-elvn-v1-enc)

**Elyvienne** adalah infrastruktur otorisasi kriptografis terpusat dan **dekripsi runtime di dalam memori (*in-memory*)** yang dibangun dengan **Rust**. Sistem ini melindungi file sumber aplikasi maupun website saat tersimpan di disk (`.enc`) pada server klien, sementara manajemen kunci, kontrol akses, rotasi kunci, dan pencabutan akses instan dikendalikan penuh oleh otoritas terpusat (**Elyvienne Core**).

- **Dokumen Kebutuhan Produk:** [PRD.md](./PRD.md) · [PRD_V2.md](./PRD_V2.md)
- **Spesifikasi Arsitektur Teknis:** [TECH_SPEC.md](./TECH_SPEC.md) · [TECH_SPEC_V2.md](./TECH_SPEC_V2.md)
- **Penjelasan Arsitektur Mendalam:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Referensi HTTP API:** [docs/API_REFERENCE.md](./docs/API_REFERENCE.md)
- **Panduan CLI:** [docs/CLI_GUIDE.md](./docs/CLI_GUIDE.md)
- **Panduan Deployment Produksi:** [deploy/DEPLOYMENT.md](./deploy/DEPLOYMENT.md)
- **Kebijakan Keamanan:** [SECURITY.md](./SECURITY.md)
- **Catatan Rilis & Kontribusi:** [CHANGELOG.md](./CHANGELOG.md), [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## 1. Fitur Utama

- **Terenkripsi Saat Tersimpan (`.enc`):** File sumber (`HTML`, `CSS`, `JS`, aset gambar, biner, modul Python/Node/PHP/Go) dienkripsi sebelum deployment menggunakan format chunked AEAD `ELVN` v1 (`AES-256-GCM` atau `ChaCha20-Poly1305`).
- **Nol Plaintext di Disk:** **Elyvienne Agent**, SDK runtime, maupun FUSE VFS mendekripsi chunk hanya di dalam memori (`Zeroizing` buffer) tanpa menulis file plaintext ke disk.
- **Manajemen Kunci Envelope Terpusat:** Hierarki tiga lapis (**Master Key → Client KEK → Resource DEK**) berbasis `AES-256-KW` (RFC 3394). Master key tidak pernah keluar dari Core.
- **Mutual TLS 1.3 + Pertukaran Kunci Ephemeral:** Komunikasi Agent ↔ Core menggunakan TLS 1.3 mTLS dengan pinning SHA-256 sertifikat, tanda tangan `Ed25519`, proteksi replay, serta pengiriman DEK melalui `X25519 + HKDF-SHA-256`.
- **Postur Fail-Closed:** Jika Core tidak terjangkau, timeout, status klien `SUSPENDED`/`REVOKED`/`EXPIRED`, kunci dicabut, atau tag AEAD tidak valid, permintaan langsung ditolak tanpa merilis plaintext.
- **Rotasi Kunci Zero-Downtime & Pencabutan Instan:** Rotasi normal menjaga KEK lama sebagai `DECRYPT_ONLY`; rotasi darurat atau pencabutan klien langsung membatalkan cache via SSE / Redis Pub/Sub.
- **Dukungan HTTP `Range` & `HEAD`:** Chunking berukuran tetap memungkinkan $O(1)$ byte-offset seeking untuk respons `206 Partial Content`.
- **Ekosistem Universal v2.0:** Library C-ABI (`elyvienne-ffi`), SDK native untuk **Python**, **Node.js**, **PHP**, dan **Go**, virtual filesystem read-only Linux (`elyvienne-fuse`), Multi-Admin **RBAC**, integrasi KMS **HashiCorp Vault Transit**, dan bus pencabutan **Redis Pub/Sub**.

---

## 2. Arsitektur Sistem

```mermaid
flowchart TB
    Visitor["Pengunjung / Aplikasi Klien"]
    Nginx["Nginx Reverse Proxy (proxy_buffering off)"]
    Agent["Elyvienne Agent / SDK / FUSE VFS (Dekripsi di Memori)"]
    Storage[("Storage Klien (Hanya File .enc)")]
    Cache["Bounded LRU Auth Cache (DEK Zeroizing, TTL singkat)"]
    Core["Elyvienne Core (Otoritas Terpusat + RBAC)"]
    DB[("SQLite / PostgreSQL (Klien, Wrapped KEK, Audit Logs, Admins)")]
    MasterKey["Master Key / Vault Transit KMS (Khusus Core)"]

    Visitor -- "HTTPS" --> Nginx
    Nginx -- "HTTP/1.1 (Tanpa Temp File Disk)" --> Agent
    Agent -- "Baca Header & Chunk .enc" --> Storage
    Agent <-- "Ambil / Simpan DEK Jangka Pendek" --> Cache
    Agent <-- "TLS 1.3 mTLS + Ed25519 + X25519" --> Core
    Core <--> DB
    Core --- MasterKey
```

---

## 3. Alur Otorisasi & Dekripsi Runtime

```mermaid
sequenceDiagram
    autonumber
    actor V as Pengunjung
    participant N as Nginx
    participant A as Elyvienne Agent
    participant S as Storage (.enc)
    participant C as Elyvienne Core

    V->>N: GET /index.html
    N->>A: Teruskan HTTP GET
    A->>S: Validasi path & baca Header ELVN v1
    Note over A: Cek LRU cache (SingleFlight jika miss)
    alt Cache Miss
        A->>A: Buat pasangan kunci ephemeral X25519 + request_id
        A->>C: POST /api/v1/decrypt/authorize (mTLS + Tanda Tangan Ed25519)
        C->>C: Verifikasi mTLS, window replay, tanda tangan Ed25519, status klien & kunci
        C->>C: Unwrap KEK (MasterKey) -> Unwrap DEK (KEK)
        C->>C: Bungkus ulang DEK dengan X25519 + HKDF-SHA-256 + AES-256-KW
        C-->>A: 200 OK (Respons tertanda + transport_wrapped_dek)
        A->>A: Verifikasi Ed25519 Core & unwrap DEK ke buffer Zeroizing
    end
    A->>S: Baca chunk terenkripsi 0..N
    A->>A: Verifikasi tag AEAD & dekripsi chunk di memori
    A-->>N: Stream plaintext terverifikasi (Cache-Control: no-store)
    N-->>V: HTTPS 200 OK
```

---

## 4. Hierarki Kunci & Primitif Kriptografi

```mermaid
flowchart TD
    MK["Elyvienne Master Key (256-bit, khusus Core / Vault)"]
    KEK["Client Key Encryption Key — KEK (256-bit, berversi per klien)"]
    DEK["Resource Data Encryption Key — DEK (256-bit, acak per file)"]
    ENC["Chunk Resource Terenkripsi (isi .enc)"]

    MK -- "AES-256-KW (RFC 3394)" --> KEK
    KEK -- "AES-256-KW (disimpan di header .enc)" --> DEK
    DEK -- "AES-256-GCM / ChaCha20-Poly1305" --> ENC
```

| Kebutuhan | Standar / Algoritma | Crate |
|---|---|---|
| Enkripsi AEAD per Chunk | `AES-256-GCM` (utama), `ChaCha20-Poly1305` (alternatif) | `aes-gcm`, `chacha20poly1305` |
| Pembungkusan Kunci Envelope & Transport | `AES-256-KW` (RFC 3394) | `aes-kw` |
| Pertukaran Kunci Transport | Ephemeral `X25519` + `HKDF-SHA-256` | `x25519-dalek`, `hkdf`, `sha2` |
| Tanda Tangan Permintaan / Respons | `Ed25519` | `ed25519-dalek` |
| Keamanan Transport | `TLS 1.3` dengan Mutual TLS (mTLS) | `rustls`, `tokio-rustls`, `reqwest` |
| Kebersihan Memori | Pembersihan otomatis saat drop | `zeroize` |

---

## 5. Siklus Hidup Klien & Kunci

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: POST /api/v1/clients (KEK v1 ACTIVE)
    ACTIVE --> SUSPENDED: PATCH status (SUSPENDED)
    SUSPENDED --> ACTIVE: PATCH status (ACTIVE)
    ACTIVE --> EXPIRED: expires_at tercapai / PATCH
    EXPIRED --> ACTIVE: Diperpanjang
    ACTIVE --> REVOKED: POST /revoke (Permanen)
    SUSPENDED --> REVOKED: POST /revoke (Permanen)
    EXPIRED --> REVOKED: POST /revoke (Permanen)
    REVOKED --> [*]: Semua kunci REVOKED (Tidak dapat diaktifkan lagi)
```

---

## 6. Format File Terenkripsi (`ELVN` v1 `.enc`)

Setiap file `.enc` terdiri dari header biner big-endian yang diikuti oleh $N = \max(1, \lceil \text{plaintext\_size} / \text{chunk\_size} \rceil)$ chunk terautentikasi:

| Offset | Field | Ukuran | Deskripsi |
|---|---|---|---|
| `0` | `magic` | 4 B | `b"ELVN"` (`0x454C564E`) |
| `4` | `format_version` | 1 B | `0x01` |
| `5` | `algorithm_id` | 1 B | `0x01` (AES-256-GCM) atau `0x02` (ChaCha20-Poly1305) |
| `6` | `flags` | 2 B | Dicadangkan (`0x0000`) |
| `8` | `key_version` | 4 B | Versi KEK klien (`>= 1`) |
| `12` | `chunk_size` | 4 B | Default `65536` (`4096..=4194304`) |
| `16` | `plaintext_size` | 8 B | Ukuran asli file dalam byte |
| `24` | `base_nonce` | 12 B | CSPRNG 96-bit base nonce |
| `36..` | `client_id`, `resource_id`, `content_type` | `u16` + UTF-8 | Metadata berawalan panjang |
| `..` | `wrapped_dek` | `u16` + 40 B | DEK resource yang dibungkus KEK klien (`AES-256-KW`) |

---

## 7. Struktur Workspace & SDK

| Komponen | Peran |
|---|---|
| [`crates/elyvienne-common`](./crates/elyvienne-common) | Enum domain bersama (`ClientStatus`, `KeyStatus`, `Algorithm`, `AdminRole`) & DTO API |
| [`crates/elyvienne-crypto`](./crates/elyvienne-crypto) | Encoder/decoder `ELVN` v1, envelope wrapping, mesin AEAD chunked, range decryptor |
| [`crates/elyvienne-cli`](./crates/elyvienne-cli) | Utilitas CLI (`keygen`, `encrypt`, `reencrypt`, `inspect`, `verify`, `--zip`) |
| [`crates/elyvienne-core`](./crates/elyvienne-core) | Server otoritas terpusat (`axum`, SQLite/PostgreSQL, mTLS, RBAC, Vault Transit, Redis Bus) |
| [`crates/elyvienne-agent`](./crates/elyvienne-agent) | Gateway reverse-proxy edge (`axum`, mTLS, LRU cache, SSE revocation, dukungan `Range`) |
| [`crates/elyvienne-ffi`](./crates/elyvienne-ffi) | Library shared C-ABI (`libelyvienne_ffi`) + `include/elyvienne.h` |
| [`crates/elyvienne-fuse`](./crates/elyvienne-fuse) | Virtual filesystem read-only (`--features linux-fuse`) untuk dekripsi transparan |
| [`sdks/python`](./sdks/python) | SDK Python (`ctypes` FFI, import hook `sys.meta_path`, ASGI & WSGI middleware) |
| [`sdks/node`](./sdks/node) | SDK Node.js ESM tanpa dependensi (`module.register` loader, Express/Next.js) |
| [`sdks/php`](./sdks/php) | SDK PHP 8.2+ (`ext-ffi`, stream wrapper `elyvienne://`, Laravel middleware & provider) |
| [`sdks/go`](./sdks/go) | SDK Pure Go (tanpa CGO, `ELVN` v1 + `net/http` / Gin middleware) |

---

## 8. Memulai Cepat (Quickstart)

```bash
# Bangun & jalankan seluruh test workspace Rust
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Generate kunci & enkripsi direktori ke .enc atau .zip
cargo run -p elyvienne-cli -- keygen --kind master
cargo run -p elyvienne-cli -- keygen --kind kek
cargo run -p elyvienne-cli -- encrypt \
  --input ./dist \
  --output /var/www/elyvienne-enc \
  --client-id client_123 \
  --kek-hex "<CLIENT_KEK_HEX>"
```

---

## 9. Lisensi

Proyek ini dilisensikan di bawah **MIT License** — lihat file [LICENSE](./LICENSE) untuk detail selengkapnya.
