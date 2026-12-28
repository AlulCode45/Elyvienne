# Elyvienne v1.0.0 — HTTP API Reference

All API endpoints communicate over **TLS 1.3** (`application/json` unless noted). Error responses follow a uniform envelope:

```json
{
  "error": {
    "code": "CLIENT_SUSPENDED",
    "message": "client authorization denied (CLIENT_SUSPENDED)"
  }
}
```

---

## 1. Canonical Ed25519 Signing Payloads

To build a custom Agent or multi-language SDK in v2.0+, sign the exact UTF-8 strings below with the client's 32-byte Ed25519 private key and base64-encode the 64-byte signature:

- **Authenticate (`POST /api/v1/agent/authenticate`):**
  ```text
  POST|/api/v1/agent/authenticate|{client_id}|{request_id}|{timestamp}
  ```
- **Events Stream (`GET /api/v1/agent/events`):**
  ```text
  GET|/api/v1/agent/events|{client_id}|{request_id}|{timestamp}
  ```
- **Decrypt Authorize Request (`POST /api/v1/decrypt/authorize`):**
  ```text
  POST|/api/v1/decrypt/authorize|{client_id}|{resource_id}|{key_version}|{wrapped_dek_b64}|{agent_eph_pubkey_b64}|{request_id}|{timestamp}
  ```
- **Decrypt Authorize Response (signed by Core Ed25519 key):**
  ```text
  ELVN_AUTH_RESP_V1|{authorization_id}|{client_id}|{resource_id}|{key_version}|{request_id}|{expires_at}|{core_eph_pubkey_b64}|{transport_wrapped_dek_b64}
  ```

---

## 2. Public & Dashboard Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/healthz` | Returns `{"status": "ok"}` (`200 OK`) |
| `GET` | `/` | Temporary redirect (`307`) to `/dashboard` |
| `GET` | `/dashboard` | Embedded Web Administrative Console |

---

## 3. Agent Endpoints (mTLS + Ed25519 + Replay Protection)

### `POST /api/v1/agent/authenticate`
Validates Agent mTLS certificate fingerprint, replay window, Ed25519 signature, and client status.
- **Response (`200 OK`):**
  ```json
  {
    "authenticated": true,
    "client_id": "client_123",
    "status": "ACTIVE",
    "active_key_version": 1,
    "server_time": "2026-12-28T12:00:00Z"
  }
  ```

### `POST /api/v1/decrypt/authorize`
Authorizes decryption of a `.enc` resource and returns an ephemerally wrapped DEK.
- **Request:**
  ```json
  {
    "client_id": "client_123",
    "resource_id": "/index.html",
    "key_version": 1,
    "wrapped_dek": "<base64_40_bytes>",
    "agent_ephemeral_pubkey": "<base64_x25519_32_bytes>",
    "request_id": "0194b1a2-7c00-7000-8000-000000000002",
    "timestamp": 1798459200,
    "signature": "<base64_ed25519_64_bytes>"
  }
  ```
- **Response (`200 OK`):**
  ```json
  {
    "authorized": true,
    "authorization_id": "auth_0194b1a2-...",
    "expires_at": "2026-12-28T12:00:30Z",
    "algorithm": "AES-256-GCM",
    "core_ephemeral_pubkey": "<base64_x25519_32_bytes>",
    "transport_wrapped_dek": "<base64_40_bytes>",
    "core_signature": "<base64_ed25519_64_bytes>"
  }
  ```

### `GET /api/v1/agent/events`
Server-Sent Events (`text/event-stream`) stream pushing real-time `RevocationEvent` JSON payloads for the authenticated `client_id`.
- **Query params:** `client_id`, `request_id`, `timestamp`, `signature`.
- **Event payload (`event: revocation`):**
  ```json
  { "client_id": "client_123", "reason": "CLIENT_REVOKED", "key_version": null }
  ```

---

## 4. Admin Endpoints (`Authorization: Bearer <ELYVIENNE_ADMIN_TOKEN>`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/admin/overview` | Aggregated client, authorization, and key rotation counts |
| `GET` | `/api/v1/admin/metrics` | Prometheus text metrics (`elyvienne_core_*`) |
| `GET` | `/api/v1/clients` | List all clients with active key versions |
| `POST` | `/api/v1/clients` | Register a new client (`201 Created`) and provision KEK v1 |
| `GET` | `/api/v1/clients/{client_id}/status` | Fetch single client status |
| `PATCH` | `/api/v1/clients/{client_id}/status` | Update status (`ACTIVE`, `SUSPENDED`, `EXPIRED`) |
| `PATCH` | `/api/v1/clients/{client_id}/credentials` | Rotate `mtls_cert_sha256`, `ed25519_public_key`, or `expires_at` |
| `GET` | `/api/v1/clients/{client_id}/keys` | List client KEK versions (metadata only, no key bytes) |
| `POST` | `/api/v1/clients/{client_id}/keys/rotate` | Rotate KEK (`{"emergency": false}` or `true`) |
| `POST` | `/api/v1/clients/{client_id}/keys/export` | Export KEK hex (`{"key_version": null}`) for CLI encryption |
| `POST` | `/api/v1/clients/{client_id}/revoke` | Permanently revoke client and all its keys |
| `GET` | `/api/v1/authorizations` | Query params: `client_id`, `limit` (1..500), `offset` |
| `GET` | `/api/v1/audit-logs` | Query params: `client_id`, `event_type`, `limit` (1..500), `offset` |

---

## 5. Edge Gateway Endpoints (`elyvienne-agent`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Agent health check |
| `GET` | `/metrics` | Prometheus metrics (`elyvienne_agent_*`) |
| `GET` / `HEAD` | `/*` | Decrypts matching `.enc` resource in memory (`200`, `206`, `400`, `403`, `404`, `416`, `500`, `503`) |
