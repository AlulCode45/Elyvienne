# Elyvienne Production Deployment Guide

## 1. Generate Master & Signing Keys

```bash
elyvienne keygen --kind master     # Store in ELYVIENNE_MASTER_KEY_HEX (Core only)
elyvienne keygen --kind ed25519    # Core signing keypair (secret -> Core, public -> Agent)
elyvienne keygen --kind ed25519    # Agent signing keypair (secret -> Agent, public -> Core DB)
```

## 2. Provision TLS 1.3 mTLS PKI

```bash
mkdir -p tls && cd tls

# 1. Root CA
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=Elyvienne Root CA" -out ca.crt

# 2. Core Server Certificate (adjust SANs for your Core hostname/IP)
openssl genrsa -out core.key 2048
openssl req -new -key core.key -subj "/CN=elyvienne-core" -out core.csr
printf "subjectAltName=DNS:elyvienne-core,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > core.ext
openssl x509 -req -in core.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out core.crt -days 825 -sha256 -extfile core.ext

# 3. Agent Client Certificate + SHA-256 Fingerprint
openssl genrsa -out agent.key 2048
openssl req -new -key agent.key -subj "/CN=client_123" -out agent.csr
printf "extendedKeyUsage=clientAuth\n" > agent.ext
openssl x509 -req -in agent.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out agent.crt -days 825 -sha256 -extfile agent.ext
cat agent.crt agent.key > agent-identity.pem

# Extract 64-char hex SHA-256 fingerprint for client registration
openssl x509 -in agent.crt -outform DER | shasum -a 256 | awk '{print $1}'
```

## 3. Register Client & Encrypt Website Assets

1. Start `elyvienne-core` and open `https://<core-host>:8443/dashboard` (or call `POST /api/v1/clients` with `Authorization: Bearer $ELYVIENNE_ADMIN_TOKEN`).
2. Encrypt your build output (`./dist`) using the client's KEK (`elyvienne encrypt --input ./dist --output /var/www/elyvienne-enc --client-id client_123 --kek-hex <HEX>`).
3. Deploy `/var/www/elyvienne-enc` (read-only) to the client server running `elyvienne-agent` behind Nginx ([nginx/elyvienne.conf](./nginx/elyvienne.conf)).

## 4. Operational Runbooks

- **Zero-Downtime Key Rotation:** Call `POST /api/v1/clients/{client_id}/keys/rotate` with `{"emergency": false}` or use the Dashboard `Keys` modal. Existing `.enc` files remain readable via `DECRYPT_ONLY`.
- **Emergency Compromise Response:** Call `POST /api/v1/clients/{client_id}/revoke` (permanent) or rotate with `{"emergency": true}`. Any cached DEK on the Agent expires within `ELYVIENNE_CACHE_TTL_SECS` (default 15s).
- **Prometheus Monitoring:**
  - Agent metrics: `GET http://127.0.0.1:8080/metrics`
  - Core metrics: `GET https://<core>:8443/api/v1/admin/metrics` (Bearer token required)
- **Client Credential Rotation:** Rotate an Agent's mTLS certificate fingerprint or Ed25519 public key without downtime via `PATCH /api/v1/clients/{client_id}/credentials` (or the Dashboard `Credentials` modal).
- **Re-encrypting Assets After Key Rotation:** Use `elyvienne reencrypt --input ./enc-v1 --output ./enc-v2 --old-kek-hex <OLD> --new-kek-hex <NEW> --new-key-version 2` to migrate `.enc` files in memory without writing plaintext to disk.
- **PostgreSQL HA Schema:** See [crates/elyvienne-core/migrations_pg/0001_initial.sql](../crates/elyvienne-core/migrations_pg/0001_initial.sql) for PostgreSQL table definitions.
