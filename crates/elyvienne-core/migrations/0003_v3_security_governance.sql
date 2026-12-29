-- Elyvienne v3.0 Phase 2: Hash-chained tamper-evident audit logs & ABAC client policies (SQLite)
ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS client_policies (
    client_id TEXT PRIMARY KEY REFERENCES clients(client_id) ON DELETE CASCADE,
    allowed_cidrs_json TEXT NOT NULL DEFAULT '[]',
    allowed_resource_prefixes_json TEXT NOT NULL DEFAULT '[]',
    allowed_utc_start_hour INTEGER,
    allowed_utc_end_hour INTEGER,
    updated_at TEXT NOT NULL
);
