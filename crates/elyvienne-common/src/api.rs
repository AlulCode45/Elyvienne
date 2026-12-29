use crate::domain::{Algorithm, ClientStatus, KeyStatus, KeyVersion};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticateRequest {
    pub client_id: String,
    pub request_id: String,
    pub timestamp: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticateResponse {
    pub authenticated: bool,
    pub client_id: String,
    pub status: ClientStatus,
    pub active_key_version: KeyVersion,
    pub server_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecryptAuthorizeRequest {
    pub client_id: String,
    pub resource_id: String,
    pub key_version: KeyVersion,
    pub wrapped_dek: String,
    pub agent_ephemeral_pubkey: String,
    pub request_id: String,
    pub timestamp: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecryptAuthorizeResponse {
    pub authorized: bool,
    pub authorization_id: String,
    pub expires_at: String,
    pub algorithm: Algorithm,
    pub core_ephemeral_pubkey: String,
    pub transport_wrapped_dek: String,
    pub core_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientStatusResponse {
    pub client_id: String,
    pub status: ClientStatus,
    pub active_key_version: KeyVersion,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRotateRequest {
    #[serde(default)]
    pub emergency: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRotateResponse {
    pub client_id: String,
    pub previous_key_version: KeyVersion,
    pub new_key_version: KeyVersion,
    pub previous_key_status: KeyStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyExportRequest {
    #[serde(default)]
    pub key_version: Option<KeyVersion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyExportResponse {
    pub client_id: String,
    pub key_version: KeyVersion,
    pub kek_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeClientRequest {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeClientResponse {
    pub client_id: String,
    pub status: ClientStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateClientRequest {
    pub client_id: String,
    pub name: String,
    pub mtls_cert_sha256: String,
    pub ed25519_public_key: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateClientResponse {
    pub client_id: String,
    pub name: String,
    pub status: ClientStatus,
    pub active_key_version: KeyVersion,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateClientStatusRequest {
    pub status: ClientStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateClientCredentialsRequest {
    #[serde(default)]
    pub mtls_cert_sha256: Option<String>,
    #[serde(default)]
    pub ed25519_public_key: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub clear_expires_at: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardOverviewResponse {
    pub total_clients: i64,
    pub active_clients: i64,
    pub suspended_clients: i64,
    pub revoked_clients: i64,
    pub expired_clients: i64,
    pub total_authorizations: i64,
    pub successful_decryptions: i64,
    pub failed_authorizations: i64,
    pub key_rotations_count: i64,
    pub server_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientSummary {
    pub client_id: String,
    pub name: String,
    pub status: ClientStatus,
    pub active_key_version: KeyVersion,
    pub mtls_cert_sha256: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientKeySummary {
    pub key_version: KeyVersion,
    pub status: KeyStatus,
    pub created_at: String,
    pub rotated_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationLogItem {
    pub authorization_id: String,
    pub client_id: String,
    pub resource_id: String,
    pub key_version: KeyVersion,
    pub request_id: String,
    pub decision: String,
    pub deny_reason: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogItem {
    pub id: i64,
    pub event_type: String,
    pub client_id: Option<String>,
    pub resource_id: Option<String>,
    pub actor: String,
    pub outcome: String,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationEvent {
    pub client_id: String,
    pub reason: String,
    pub key_version: Option<KeyVersion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAdminUserRequest {
    pub email: String,
    pub role: crate::domain::AdminRole,
    #[serde(default)]
    pub oidc_subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminUserSummary {
    pub user_id: String,
    pub email: String,
    pub role: crate::domain::AdminRole,
    pub oidc_subject: Option<String>,
    pub active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAdminUserResponse {
    pub user: AdminUserSummary,
    pub api_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditChainVerificationResponse {
    pub valid: bool,
    pub total_entries: i64,
    pub verified_entries: i64,
    pub broken_at_id: Option<i64>,
    pub head_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientPolicyDto {
    pub client_id: String,
    pub allowed_cidrs: Vec<String>,
    pub allowed_resource_prefixes: Vec<String>,
    pub allowed_utc_start_hour: Option<u8>,
    pub allowed_utc_end_hour: Option<u8>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpsertClientPolicyRequest {
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub allowed_resource_prefixes: Vec<String>,
    #[serde(default)]
    pub allowed_utc_start_hour: Option<u8>,
    #[serde(default)]
    pub allowed_utc_end_hour: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

impl ApiErrorEnvelope {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: ApiErrorBody {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_dto_serde_roundtrip() {
        let req = DecryptAuthorizeRequest {
            client_id: "client_123".to_string(),
            resource_id: "/index.html".to_string(),
            key_version: 3,
            wrapped_dek: "AAAA".to_string(),
            agent_ephemeral_pubkey: "BBBB".to_string(),
            request_id: "0194b1a2-7c00-7000-8000-000000000002".to_string(),
            timestamp: 1766683201,
            signature: "CCCC".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let decoded: DecryptAuthorizeRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req, decoded);

        let err = ApiErrorEnvelope::new("CLIENT_SUSPENDED", "Client is suspended");
        let err_json = serde_json::to_string(&err).unwrap();
        let err_decoded: ApiErrorEnvelope = serde_json::from_str(&err_json).unwrap();
        assert_eq!(err, err_decoded);
    }
}
