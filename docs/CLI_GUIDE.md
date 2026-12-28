# Elyvienne CLI Guide (`elyvienne` v1.0.0)

The `elyvienne` CLI (`crates/elyvienne-cli`) handles key generation, pre-deployment `.enc` encryption, `.zip` packaging, in-memory key-version migration (`reencrypt`), header inspection, and integrity verification.

---

## 1. `keygen` — Generate Cryptographic Keys

```bash
# 256-bit Master Key (keep exclusively on Elyvienne Core)
elyvienne keygen --kind master

# 256-bit Client KEK (for offline testing/encryption)
elyvienne keygen --kind kek

# Ed25519 keypair (JSON: secret_hex + public_hex)
elyvienne keygen --kind ed25519
```

---

## 2. `encrypt` — Encrypt Files or Directories

### Option A: Using a Local KEK Hex

```bash
elyvienne encrypt \
  --input ./dist \
  --output /var/www/elyvienne-enc \
  --client-id client_123 \
  --kek-hex "<64_HEX_CHARS>" \
  --key-version 1 \
  --algorithm aes256gcm
```

### Option B: Auto-Fetch KEK Directly from Elyvienne Core

```bash
elyvienne encrypt \
  --input ./dist \
  --output /var/www/elyvienne-enc \
  --client-id client_123 \
  --core-url https://core.example.com:8443 \
  --admin-token "$ELYVIENNE_ADMIN_TOKEN"
```

### Option C: Bundle Directly into a `.zip` Archive (`--zip`)

```bash
elyvienne encrypt \
  --input ./dist \
  --output ./site-encrypted.zip \
  --client-id client_123 \
  --kek-hex "<64_HEX_CHARS>" \
  --zip
```

> `.DS_Store` files are automatically skipped during directory encryption. Supported `--algorithm` values: `aes256gcm` (default) or `chacha20`.

---

## 3. `reencrypt` — Migrate `.enc` Files After Key Rotation

Re-encrypts `.enc` files **in memory** from an old KEK/version to a new KEK/`key_version` without writing plaintext to disk:

```bash
elyvienne reencrypt \
  --input /var/www/elyvienne-enc-v1 \
  --output /var/www/elyvienne-enc-v2 \
  --old-kek-hex "<OLD_KEK_HEX>" \
  --new-kek-hex "<NEW_KEK_HEX>" \
  --new-key-version 2
```

Add `--zip` to package the migrated `.enc` files directly into a `.zip` archive.

---

## 4. `inspect` & `verify`

```bash
# Inspect ELVN v1 header metadata without decrypting
elyvienne inspect --input /var/www/elyvienne-enc/index.html.enc

# Verify AEAD authentication tags & byte count in memory (zero disk writes)
elyvienne verify \
  --input /var/www/elyvienne-enc/index.html.enc \
  --kek-hex "<64_HEX_CHARS>"
```
