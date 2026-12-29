use super::auth::verify_admin_role;
use crate::db::now_rfc3339;
use crate::error::CoreError;
use crate::policy::validate_cidr;
use crate::state::CoreState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use elyvienne_common::api::{ClientPolicyDto, UpsertClientPolicyRequest};
use elyvienne_common::domain::AdminRole;
use serde_json::json;
use std::sync::Arc;

pub(super) async fn get_client_policy(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<ClientPolicyDto>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let _ = state.repo.get_client(&client_id).await?;
    let policy = state
        .repo
        .get_client_policy(&client_id)
        .await?
        .unwrap_or_else(|| ClientPolicyDto {
            client_id,
            allowed_cidrs: Vec::new(),
            allowed_resource_prefixes: Vec::new(),
            allowed_utc_start_hour: None,
            allowed_utc_end_hour: None,
            updated_at: now_rfc3339(),
        });
    Ok(Json(policy))
}

pub(super) async fn upsert_client_policy(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpsertClientPolicyRequest>,
) -> Result<Json<ClientPolicyDto>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::Operator).await?;

    for cidr in &req.allowed_cidrs {
        if !validate_cidr(cidr) {
            return Err(CoreError::bad_request(
                "INVALID_REQUEST",
                format!("invalid CIDR or IP address: {cidr}"),
            ));
        }
    }
    if req.allowed_utc_start_hour.is_some() != req.allowed_utc_end_hour.is_some() {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "both allowed_utc_start_hour and allowed_utc_end_hour must be set together",
        ));
    }
    if let (Some(s), Some(e)) = (req.allowed_utc_start_hour, req.allowed_utc_end_hour)
        && (s > 23 || e > 23)
    {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "UTC hours must be between 0 and 23",
        ));
    }

    let saved = state.repo.upsert_client_policy(&client_id, &req).await?;
    state
        .repo
        .record_audit_log(
            "POLICY_UPDATED",
            Some(&client_id),
            None,
            &admin.actor,
            "SUCCESS",
            &json!({
                "allowed_cidrs_count": saved.allowed_cidrs.len(),
                "allowed_prefixes_count": saved.allowed_resource_prefixes.len(),
            }),
        )
        .await?;

    Ok(Json(saved))
}
