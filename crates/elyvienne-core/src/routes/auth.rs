use crate::db::{ClientRecord, is_expired};
use crate::error::CoreError;
use crate::state::CoreState;
use crate::tls::PeerCertFingerprint;
use axum::extract::Extension;
use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use elyvienne_common::domain::{AdminRole, ClientStatus};
use elyvienne_crypto::verify_signature;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub(super) struct AdminIdentity {
    pub actor: String,
}

pub(super) async fn verify_admin_role(
    state: &CoreState,
    headers: &HeaderMap,
    required: AdminRole,
) -> Result<AdminIdentity, CoreError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CoreError::unauthorized("UNAUTHORIZED", "missing Authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| CoreError::unauthorized("UNAUTHORIZED", "invalid Authorization scheme"))?;

    let expected = state.admin_token.as_bytes();
    let provided = token.as_bytes();
    if expected.len() == provided.len() && bool::from(expected.ct_eq(provided)) {
        return Ok(AdminIdentity {
            actor: "admin".to_string(),
        });
    }

    let token_hash = hex::encode(Sha256::digest(provided));
    let Some(user) = state
        .repo
        .get_active_admin_by_token_hash(&token_hash)
        .await?
    else {
        return Err(CoreError::unauthorized(
            "UNAUTHORIZED",
            "invalid admin token",
        ));
    };

    if !user.role.permits(required) {
        return Err(CoreError::forbidden(
            "INSUFFICIENT_ROLE",
            format!(
                "role {} cannot perform this action (requires {})",
                user.role, required
            ),
        ));
    }

    Ok(AdminIdentity {
        actor: format!("admin:{}", user.email),
    })
}

pub(super) fn verify_mtls_identity(
    state: &CoreState,
    peer_fp: Option<Extension<PeerCertFingerprint>>,
    client: &ClientRecord,
) -> Result<(), CoreError> {
    let fp_opt = peer_fp.and_then(|Extension(PeerCertFingerprint(fp))| fp);
    match fp_opt {
        Some(fp) => {
            if !fp.eq_ignore_ascii_case(&client.mtls_cert_sha256) {
                return Err(CoreError::unauthorized(
                    "MTLS_IDENTITY_MISMATCH",
                    "client mTLS certificate does not match registered client_id",
                ));
            }
            Ok(())
        }
        None if state.require_mtls => Err(CoreError::unauthorized(
            "MTLS_REQUIRED",
            "client mTLS certificate is required",
        )),
        None => Ok(()),
    }
}

pub(super) fn verify_client_signature(
    client: &ClientRecord,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), CoreError> {
    let pub_bytes: [u8; 32] = hex::decode(client.ed25519_public_key.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CoreError::Internal("invalid stored client public key".to_string()))?;

    let sig_bytes: [u8; 64] = B64
        .decode(signature_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CoreError::unauthorized("AUTHENTICATION_FAILED", "malformed Ed25519 signature")
        })?;

    verify_signature(&pub_bytes, message, &sig_bytes)
        .map_err(|_| CoreError::unauthorized("AUTHENTICATION_FAILED", "invalid Ed25519 signature"))
}

pub(super) async fn ensure_client_active(
    client: &ClientRecord,
    state: &CoreState,
    resource_id: Option<&str>,
    request_id: &str,
    event_type: &str,
) -> Result<(), CoreError> {
    let deny_code = match client.status {
        ClientStatus::Active => {
            if is_expired(client.expires_at.as_deref())? {
                Some("CLIENT_EXPIRED")
            } else {
                None
            }
        }
        ClientStatus::Suspended => Some("CLIENT_SUSPENDED"),
        ClientStatus::Revoked => Some("CLIENT_REVOKED"),
        ClientStatus::Expired => Some("CLIENT_EXPIRED"),
    };

    if let Some(code) = deny_code {
        state
            .metrics
            .auth_deny_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = state
            .repo
            .record_audit_log(
                event_type,
                Some(&client.client_id),
                resource_id,
                &format!("agent:{}", client.client_id),
                "FAILURE",
                &json!({ "reason": code, "request_id": request_id }),
            )
            .await;
        return Err(CoreError::forbidden(
            code,
            format!("client authorization denied ({code})"),
        ));
    }
    Ok(())
}
