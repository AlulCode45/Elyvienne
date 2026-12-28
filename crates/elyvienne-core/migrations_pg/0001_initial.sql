-- PostgreSQL schema for Elyvienne Core (HA / multi-instance deployments)

CREATE TABLE IF NOT EXISTS clients (
    client_id           TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED')),
    mtls_cert_sha256    TEXT NOT NULL UNIQUE,
    ed25519_public_key  TEXT NOT NULL,
    expires_at          TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_keys (
    id                  BIGSERIAL PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    key_version         INTEGER NOT NULL,
    wrapped_kek         BYTEA NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DECRYPT_ONLY', 'REVOKED')),
    created_at          TEXT NOT NULL,
    rotated_at          TEXT,
    revoked_at          TEXT,
    UNIQUE (client_id, key_version)
);

CREATE INDEX IF NOT EXISTS idx_client_keys_lookup
    ON client_keys (client_id, key_version, status);

CREATE TABLE IF NOT EXISTS authorizations (
    authorization_id    TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    resource_id         TEXT NOT NULL,
    key_version         INTEGER NOT NULL,
    request_id          TEXT NOT NULL UNIQUE,
    decision            TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY')),
    deny_reason         TEXT,
    issued_at           TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authorizations_client_time
    ON authorizations (client_id, issued_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id                  BIGSERIAL PRIMARY KEY,
    event_type          TEXT NOT NULL,
    client_id           TEXT,
    resource_id         TEXT,
    actor               TEXT NOT NULL,
    outcome             TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE')),
    detail_json         TEXT NOT NULL,
    created_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_client_time
    ON audit_logs (client_id, created_at);
