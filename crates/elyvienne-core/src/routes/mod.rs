mod admin_audit;
mod admin_clients;
mod admin_keys;
mod admin_policies;
mod admin_users;
mod agent;
mod auth;

pub use admin_audit::{AuditLogsQuery, AuthorizationsQuery};
pub use agent::AgentEventsQuery;

use crate::dashboard::dashboard_routes;
use crate::state::CoreState;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;

pub fn build_router(state: Arc<CoreState>) -> Router {
    Router::new()
        .merge(dashboard_routes())
        .route("/healthz", get(healthz))
        .route(
            "/api/v1/agent/authenticate",
            post(agent::agent_authenticate),
        )
        .route("/api/v1/agent/events", get(agent::agent_events))
        .route("/api/v1/decrypt/authorize", post(agent::decrypt_authorize))
        .route("/api/v1/admin/overview", get(admin_audit::admin_overview))
        .route("/api/v1/admin/runtime", get(admin_audit::admin_runtime))
        .route("/api/v1/admin/metrics", get(admin_audit::admin_metrics))
        .route(
            "/api/v1/admin/users",
            get(admin_users::list_admin_users).post(admin_users::create_admin_user),
        )
        .route(
            "/api/v1/admin/users/{user_id}/deactivate",
            post(admin_users::deactivate_admin_user),
        )
        .route(
            "/api/v1/clients",
            get(admin_clients::list_clients).post(admin_clients::create_client),
        )
        .route(
            "/api/v1/clients/{client_id}/keys",
            get(admin_keys::list_client_keys),
        )
        .route(
            "/api/v1/authorizations",
            get(admin_audit::list_authorizations),
        )
        .route("/api/v1/audit-logs", get(admin_audit::list_audit_logs))
        .route(
            "/api/v1/audit-logs/verify",
            get(admin_audit::verify_audit_logs),
        )
        .route(
            "/api/v1/clients/{client_id}/policy",
            get(admin_policies::get_client_policy).put(admin_policies::upsert_client_policy),
        )
        .route(
            "/api/v1/clients/{client_id}/status",
            get(admin_clients::get_client_status),
        )
        .route(
            "/api/v1/clients/{client_id}/status",
            patch(admin_clients::update_client_status),
        )
        .route(
            "/api/v1/clients/{client_id}/credentials",
            patch(admin_clients::update_client_credentials),
        )
        .route(
            "/api/v1/clients/{client_id}/keys/rotate",
            post(admin_keys::rotate_client_key),
        )
        .route(
            "/api/v1/clients/{client_id}/keys/export",
            post(admin_keys::export_client_key),
        )
        .route(
            "/api/v1/clients/{client_id}/revoke",
            post(admin_clients::revoke_client),
        )
        .with_state(state)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}
