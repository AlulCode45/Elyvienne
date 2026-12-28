use super::auth::verify_admin_role;
use crate::error::CoreError;
use crate::state::CoreState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use elyvienne_common::api::{
    ClientKeySummary, KeyExportRequest, KeyExportResponse, KeyRotateRequest, KeyRotateResponse,
    RevocationEvent,
};
use elyvienne_common::domain::{AdminRole, KeyStatus};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) async fn rotate_client_key(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<KeyRotateRequest>,
) -> Result<Json<KeyRotateResponse>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::Operator).await?;
    let (prev_ver, new_ver, prev_status) = state
        .repo
        .rotate_client_key(&client_id, req.emergency, &state.master_key)
        .await?;

    state
        .repo
        .record_audit_log(
            "KEY_ROTATE",
            Some(&client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({
                "previous_key_version": prev_ver,
                "new_key_version": new_ver,
                "previous_key_status": prev_status,
                "emergency": req.emergency,
            }),
        )
        .await?;

    state
        .metrics
        .key_rotations_total
        .fetch_add(1, Ordering::Relaxed);

    if req.emergency {
        let _ = state.revocation_tx.send(RevocationEvent {
            client_id: client_id.clone(),
            reason: "KEY_REVOKED".to_string(),
            key_version: Some(prev_ver),
        });
    }

    Ok(Json(KeyRotateResponse {
        client_id,
        previous_key_version: prev_ver,
        new_key_version: new_ver,
        previous_key_status: prev_status,
    }))
}

pub(super) async fn export_client_key(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<KeyExportRequest>,
) -> Result<Json<KeyExportResponse>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::SecurityAdmin).await?;
    let _ = state.repo.get_client(&client_id).await?;

    let key_version = match req.key_version {
        Some(v) => v,
        None => state.repo.get_active_key_version(&client_id).await?,
    };

    let key_record = state.repo.get_client_key(&client_id, key_version).await?;
    if key_record.status == KeyStatus::Revoked {
        return Err(CoreError::forbidden(
            "KEY_REVOKED",
            format!("key version {key_version} has been revoked"),
        ));
    }

    let kek = state
        .master_key
        .unwrap_kek(&key_record.wrapped_kek)
        .map_err(|e| CoreError::Internal(format!("KEK unwrap failed: {e}")))?;

    state
        .repo
        .record_audit_log(
            "KEY_EXPORT",
            Some(&client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "key_version": key_version }),
        )
        .await?;

    Ok(Json(KeyExportResponse {
        client_id,
        key_version,
        kek_hex: hex::encode(kek.as_bytes()),
    }))
}

pub(super) async fn list_client_keys(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<Vec<ClientKeySummary>>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let keys = state.repo.list_client_keys(&client_id).await?;
    Ok(Json(keys))
}
