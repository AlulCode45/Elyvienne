use super::auth::verify_admin_role;
use crate::error::CoreError;
use crate::state::CoreState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use elyvienne_common::api::{
    ClientStatusResponse, ClientSummary, CreateClientRequest, CreateClientResponse,
    RevocationEvent, RevokeClientRequest, RevokeClientResponse, UpdateClientCredentialsRequest,
    UpdateClientStatusRequest,
};
use elyvienne_common::domain::{AdminRole, ClientStatus};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) async fn create_client(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Json(req): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<CreateClientResponse>), CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::Operator).await?;
    if req.client_id.trim().is_empty() || req.client_id.len() > 128 {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "client_id must be 1..=128 characters",
        ));
    }
    if req.name.trim().is_empty() {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "name must not be empty",
        ));
    }

    let pub_bytes = hex::decode(req.ed25519_public_key.trim())
        .map_err(|_| CoreError::bad_request("INVALID_REQUEST", "ed25519_public_key must be hex"))?;
    if pub_bytes.len() != 32 {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "ed25519_public_key must be 32 bytes (64 hex chars)",
        ));
    }

    let fp_norm = req.mtls_cert_sha256.trim().to_ascii_lowercase();
    if fp_norm.len() != 64 || hex::decode(&fp_norm).is_err() {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "mtls_cert_sha256 must be 64 hex chars",
        ));
    }

    let (client, active_key_version) = state
        .repo
        .create_client(
            &req.client_id,
            &req.name,
            &fp_norm,
            &req.ed25519_public_key.trim().to_ascii_lowercase(),
            req.expires_at.as_deref(),
            &state.master_key,
        )
        .await?;

    state
        .repo
        .record_audit_log(
            "CLIENT_CREATED",
            Some(&client.client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "active_key_version": active_key_version }),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateClientResponse {
            client_id: client.client_id,
            name: client.name,
            status: client.status,
            active_key_version,
            created_at: client.created_at,
        }),
    ))
}

pub(super) async fn get_client_status(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<ClientStatusResponse>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let client = state.repo.get_client(&client_id).await?;
    let active_key_version = state.repo.get_active_key_version(&client_id).await?;

    Ok(Json(ClientStatusResponse {
        client_id: client.client_id,
        status: client.status,
        active_key_version,
        updated_at: client.updated_at,
    }))
}

pub(super) async fn update_client_status(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpdateClientStatusRequest>,
) -> Result<Json<ClientStatusResponse>, CoreError> {
    let required = if req.status == ClientStatus::Revoked {
        AdminRole::SecurityAdmin
    } else {
        AdminRole::Operator
    };
    let admin = verify_admin_role(&state, &headers, required).await?;
    let updated = state
        .repo
        .update_client_status(&client_id, req.status)
        .await?;
    let active_key_version = state.repo.get_active_key_version(&client_id).await?;

    state
        .repo
        .record_audit_log(
            "STATUS_CHANGE",
            Some(&updated.client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "new_status": updated.status }),
        )
        .await?;

    if matches!(
        updated.status,
        ClientStatus::Suspended | ClientStatus::Expired | ClientStatus::Revoked
    ) {
        let _ = state.revocation_tx.send(RevocationEvent {
            client_id: updated.client_id.clone(),
            reason: format!("CLIENT_{}", updated.status),
            key_version: None,
        });
    }

    Ok(Json(ClientStatusResponse {
        client_id: updated.client_id,
        status: updated.status,
        active_key_version,
        updated_at: updated.updated_at,
    }))
}

pub(super) async fn update_client_credentials(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpdateClientCredentialsRequest>,
) -> Result<Json<ClientSummary>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::Operator).await?;

    let norm_fp = match req.mtls_cert_sha256.as_deref() {
        Some(raw) => {
            let fp = raw.trim().to_ascii_lowercase();
            if fp.len() != 64 || hex::decode(&fp).is_err() {
                return Err(CoreError::bad_request(
                    "INVALID_REQUEST",
                    "mtls_cert_sha256 must be 64 hex chars",
                ));
            }
            Some(fp)
        }
        None => None,
    };

    let norm_pub = match req.ed25519_public_key.as_deref() {
        Some(raw) => {
            let pk = raw.trim().to_ascii_lowercase();
            let decoded = hex::decode(&pk).map_err(|_| {
                CoreError::bad_request("INVALID_REQUEST", "ed25519_public_key must be hex")
            })?;
            if decoded.len() != 32 {
                return Err(CoreError::bad_request(
                    "INVALID_REQUEST",
                    "ed25519_public_key must be 32 bytes (64 hex chars)",
                ));
            }
            Some(pk)
        }
        None => None,
    };

    let summary = state
        .repo
        .update_client_credentials(
            &client_id,
            norm_fp.as_deref(),
            norm_pub.as_deref(),
            req.expires_at.as_deref(),
            req.clear_expires_at,
        )
        .await?;

    state
        .repo
        .record_audit_log(
            "CREDENTIALS_UPDATED",
            Some(&summary.client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({
                "updated_mtls_cert": norm_fp.is_some(),
                "updated_ed25519_key": norm_pub.is_some(),
                "updated_expires_at": req.expires_at.is_some() || req.clear_expires_at,
            }),
        )
        .await?;

    Ok(Json(summary))
}

pub(super) async fn revoke_client(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<RevokeClientRequest>,
) -> Result<Json<RevokeClientResponse>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::SecurityAdmin).await?;
    let updated = state.repo.revoke_client(&client_id).await?;

    state
        .repo
        .record_audit_log(
            "CLIENT_REVOKE",
            Some(&updated.client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "reason": req.reason }),
        )
        .await?;

    state
        .metrics
        .client_revocations_total
        .fetch_add(1, Ordering::Relaxed);

    let _ = state.revocation_tx.send(RevocationEvent {
        client_id: updated.client_id.clone(),
        reason: "CLIENT_REVOKED".to_string(),
        key_version: None,
    });

    Ok(Json(RevokeClientResponse {
        client_id: updated.client_id,
        status: updated.status,
    }))
}

pub(super) async fn list_clients(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ClientSummary>>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let clients = state.repo.list_clients().await?;
    Ok(Json(clients))
}
