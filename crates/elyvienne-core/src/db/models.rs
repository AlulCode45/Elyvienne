use elyvienne_common::domain::{ClientStatus, KeyStatus, KeyVersion};

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub client_id: String,
    pub name: String,
    pub status: ClientStatus,
    pub mtls_cert_sha256: String,
    pub ed25519_public_key: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ClientKeyRecord {
    pub client_id: String,
    pub key_version: KeyVersion,
    pub wrapped_kek: [u8; 40],
    pub status: KeyStatus,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditLogRecord {
    pub id: i64,
    pub event_type: String,
    pub client_id: Option<String>,
    pub resource_id: Option<String>,
    pub actor: String,
    pub outcome: String,
    pub detail_json: String,
    pub created_at: String,
}
