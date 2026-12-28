-- Elyvienne v2.0 Multi-Admin RBAC & OIDC users table (SQLite)
CREATE TABLE IF NOT EXISTS admin_users (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('VIEWER', 'OPERATOR', 'SECURITY_ADMIN')),
    token_sha256 TEXT NOT NULL UNIQUE,
    oidc_subject TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_users_token_sha256 ON admin_users(token_sha256);
