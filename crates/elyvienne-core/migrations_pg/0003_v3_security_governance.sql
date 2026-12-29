-- Elyvienne v3.0 Phase 2: Hash-chained tamper-evident audit logs & ABAC client policies (PostgreSQL)
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS client_policies (
    client_id TEXT PRIMARY KEY REFERENCES clients(client_id) ON DELETE CASCADE,
    allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
    allowed_resource_prefixes_json TEXT NOT NULL DEFAULT '[]',
    allowed_utc_start_hour SMALLINT,
    allowed_utc_end_hour SMALLINT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
