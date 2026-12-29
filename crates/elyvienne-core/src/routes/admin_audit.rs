use super::auth::verify_admin_role;
use crate::error::CoreError;
use crate::runtime::{RuntimeInfo, current_runtime_info};
use crate::state::CoreState;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use elyvienne_common::api::{
    AuditChainVerificationResponse, AuditLogItem, AuthorizationLogItem, DashboardOverviewResponse,
};
use elyvienne_common::domain::AdminRole;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct AuthorizationsQuery {
    pub client_id: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub client_id: Option<String>,
    pub event_type: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub(super) async fn admin_overview(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<DashboardOverviewResponse>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let overview = state.repo.get_dashboard_overview().await?;
    Ok(Json(overview))
}

pub(super) async fn admin_runtime(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<RuntimeInfo>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    Ok(Json(current_runtime_info(
        state.require_mtls,
        state.auth_lease_secs,
    )))
}

pub(super) async fn admin_metrics(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Response, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

pub(super) async fn list_authorizations(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Query(query): Query<AuthorizationsQuery>,
) -> Result<Json<Vec<AuthorizationLogItem>>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let cid = query.client_id.as_deref().filter(|s| !s.trim().is_empty());
    let limit = query.limit.unwrap_or(100);
    let offset = query.offset.unwrap_or(0);
    let items = state.repo.list_authorizations(cid, limit, offset).await?;
    Ok(Json(items))
}

pub(super) async fn list_audit_logs(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Query(query): Query<AuditLogsQuery>,
) -> Result<Json<Vec<AuditLogItem>>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let cid = query.client_id.as_deref().filter(|s| !s.trim().is_empty());
    let evt = query.event_type.as_deref().filter(|s| !s.trim().is_empty());
    let limit = query.limit.unwrap_or(100);
    let offset = query.offset.unwrap_or(0);
    let items = state
        .repo
        .list_audit_logs_filtered(cid, evt, limit, offset)
        .await?;
    Ok(Json(items))
}

pub(super) async fn verify_audit_logs(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<AuditChainVerificationResponse>, CoreError> {
    let _admin = verify_admin_role(&state, &headers, AdminRole::Viewer).await?;
    let report = state.repo.verify_audit_chain().await?;
    Ok(Json(report))
}
