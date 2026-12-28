-- Elyvienne v2.0 Multi-Admin RBAC & OIDC users table (PostgreSQL)
CREATE TABLE IF NOT EXISTS admin_users (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('VIEWER', 'OPERATOR', 'SECURITY_ADMIN')),
    token_sha256 TEXT NOT NULL UNIQUE,
    oidc_subject TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_users_token_sha256 ON admin_users(token_sha256);
