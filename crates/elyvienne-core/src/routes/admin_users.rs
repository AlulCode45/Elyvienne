use super::auth::verify_admin_role;
use crate::error::CoreError;
use crate::state::CoreState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use elyvienne_common::api::{AdminUserSummary, CreateAdminUserRequest, CreateAdminUserResponse};
use elyvienne_common::domain::AdminRole;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(super) async fn list_admin_users(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AdminUserSummary>>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::SecurityAdmin).await?;
    let users = state.repo.list_admin_users().await?;
    Ok(Json(users))
}

pub(super) async fn create_admin_user(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Json(req): Json<CreateAdminUserRequest>,
) -> Result<(StatusCode, Json<CreateAdminUserResponse>), CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::SecurityAdmin).await?;
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "valid email address is required",
        ));
    }

    let mut random_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut random_bytes);
    let api_token = format!("elyv_adm_{}", hex::encode(random_bytes));
    let token_sha256 = hex::encode(Sha256::digest(api_token.as_bytes()));

    let user = state
        .repo
        .create_admin_user(&email, req.role, &token_sha256, req.oidc_subject.as_deref())
        .await?;

    state
        .repo
        .record_audit_log(
            "ADMIN_USER_CREATED",
            None,
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "user_id": user.user_id, "email": user.email, "role": user.role }),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateAdminUserResponse { user, api_token }),
    ))
}

pub(super) async fn deactivate_admin_user(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<AdminUserSummary>, CoreError> {
    let admin = verify_admin_role(&state, &headers, AdminRole::SecurityAdmin).await?;
    let updated = state.repo.deactivate_admin_user(&user_id).await?;

    state
        .repo
        .record_audit_log(
            "ADMIN_USER_DEACTIVATED",
            None,
            None,
            &admin.actor,
            "SUCCESS",
            &json!({ "user_id": updated.user_id, "email": updated.email }),
        )
        .await?;

    Ok(Json(updated))
}
