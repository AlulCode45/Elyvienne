use crate::dashboard::dashboard_routes;
use crate::db::{ClientRecord, is_expired, now_rfc3339};
use crate::error::CoreError;
use crate::state::CoreState;
use crate::tls::PeerCertFingerprint;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration, Utc};
use elyvienne_common::api::{
    AuditLogItem, AuthenticateRequest, AuthenticateResponse, AuthorizationLogItem,
    ClientKeySummary, ClientStatusResponse, ClientSummary, CreateClientRequest,
    CreateClientResponse, DashboardOverviewResponse, DecryptAuthorizeRequest,
    DecryptAuthorizeResponse, KeyExportRequest, KeyExportResponse, KeyRotateRequest,
    KeyRotateResponse, RevocationEvent, RevokeClientRequest, RevokeClientResponse,
    UpdateClientCredentialsRequest, UpdateClientStatusRequest,
};
use elyvienne_common::domain::{Algorithm, ClientStatus, KeyStatus};
use elyvienne_crypto::{
    WRAPPED_DEK_LEN, canonical_authenticate_payload, canonical_authorize_request_payload,
    canonical_authorize_response_payload, canonical_events_payload, verify_signature,
    wrap_dek_for_transport,
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration as StdDuration;
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct AgentEventsQuery {
    pub client_id: String,
    pub request_id: String,
    pub timestamp: i64,
    pub signature: String,
}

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

pub fn build_router(state: Arc<CoreState>) -> Router {
    Router::new()
        .merge(dashboard_routes())
        .route("/healthz", get(healthz))
        .route("/api/v1/agent/authenticate", post(agent_authenticate))
        .route("/api/v1/agent/events", get(agent_events))
        .route("/api/v1/decrypt/authorize", post(decrypt_authorize))
        .route("/api/v1/admin/overview", get(admin_overview))
        .route("/api/v1/admin/metrics", get(admin_metrics))
        .route("/api/v1/clients", get(list_clients).post(create_client))
        .route("/api/v1/clients/{client_id}/keys", get(list_client_keys))
        .route("/api/v1/authorizations", get(list_authorizations))
        .route("/api/v1/audit-logs", get(list_audit_logs))
        .route("/api/v1/clients/{client_id}/status", get(get_client_status))
        .route(
            "/api/v1/clients/{client_id}/status",
            patch(update_client_status),
        )
        .route(
            "/api/v1/clients/{client_id}/credentials",
            patch(update_client_credentials),
        )
        .route(
            "/api/v1/clients/{client_id}/keys/rotate",
            post(rotate_client_key),
        )
        .route(
            "/api/v1/clients/{client_id}/keys/export",
            post(export_client_key),
        )
        .route("/api/v1/clients/{client_id}/revoke", post(revoke_client))
        .with_state(state)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn agent_authenticate(
    State(state): State<Arc<CoreState>>,
    peer_fp: Option<Extension<PeerCertFingerprint>>,
    Json(req): Json<AuthenticateRequest>,
) -> Result<Json<AuthenticateResponse>, CoreError> {
    state.rate_limiter.check(&req.client_id)?;
    if let Err(err) = state
        .replay_cache
        .validate_and_record(&req.request_id, req.timestamp)
    {
        state
            .metrics
            .replay_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(err);
    }

    let client = state.repo.get_client(&req.client_id).await?;
    verify_mtls_identity(&state, peer_fp, &client)?;

    let payload = canonical_authenticate_payload(&req.client_id, &req.request_id, req.timestamp);
    if let Err(err) = verify_client_signature(&client, &payload, &req.signature) {
        state
            .metrics
            .auth_deny_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = state
            .repo
            .record_audit_log(
                "AUTH_FAIL",
                Some(&client.client_id),
                None,
                &format!("agent:{}", client.client_id),
                "FAILURE",
                &json!({ "reason": "invalid_signature", "request_id": req.request_id }),
            )
            .await;
        return Err(err);
    }

    ensure_client_active(&client, &state, None, &req.request_id, "AUTH_FAIL").await?;

    let active_key_version = state.repo.get_active_key_version(&client.client_id).await?;

    state
        .repo
        .record_audit_log(
            "AUTH_SUCCESS",
            Some(&client.client_id),
            None,
            &format!("agent:{}", client.client_id),
            "SUCCESS",
            &json!({ "request_id": req.request_id, "active_key_version": active_key_version }),
        )
        .await?;

    Ok(Json(AuthenticateResponse {
        authenticated: true,
        client_id: client.client_id,
        status: client.status,
        active_key_version,
        server_time: now_rfc3339(),
    }))
}

async fn agent_events(
    State(state): State<Arc<CoreState>>,
    peer_fp: Option<Extension<PeerCertFingerprint>>,
    Query(q): Query<AgentEventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, CoreError> {
    state.rate_limiter.check(&q.client_id)?;
    if let Err(err) = state
        .replay_cache
        .validate_and_record(&q.request_id, q.timestamp)
    {
        state
            .metrics
            .replay_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(err);
    }

    let client = state.repo.get_client(&q.client_id).await?;
    verify_mtls_identity(&state, peer_fp, &client)?;

    let payload = canonical_events_payload(&q.client_id, &q.request_id, q.timestamp);
    verify_client_signature(&client, &payload, &q.signature)?;
    ensure_client_active(&client, &state, None, &q.request_id, "AUTH_FAIL").await?;

    let rx = state.revocation_tx.subscribe();
    let target_client = client.client_id;

    let stream = futures_util::stream::unfold(rx, move |mut rx| {
        let target_client = target_client.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(ev) if ev.client_id == target_client => {
                        let json_str = serde_json::to_string(&ev).unwrap_or_default();
                        let event = Event::default().event("revocation").data(json_str);
                        return Some((Ok(event), rx));
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let ev = RevocationEvent {
                            client_id: target_client.clone(),
                            reason: "STREAM_LAGGED".to_string(),
                            key_version: None,
                        };
                        let json_str = serde_json::to_string(&ev).unwrap_or_default();
                        let event = Event::default().event("revocation").data(json_str);
                        return Some((Ok(event), rx));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(StdDuration::from_secs(15))))
}

async fn decrypt_authorize(
    State(state): State<Arc<CoreState>>,
    peer_fp: Option<Extension<PeerCertFingerprint>>,
    Json(req): Json<DecryptAuthorizeRequest>,
) -> Result<Json<DecryptAuthorizeResponse>, CoreError> {
    if req.resource_id.trim().is_empty() || req.resource_id.len() > 256 {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "resource_id must be 1..=256 characters",
        ));
    }
    if req.key_version == 0 {
        return Err(CoreError::bad_request(
            "INVALID_REQUEST",
            "key_version must be >= 1",
        ));
    }

    state.rate_limiter.check(&req.client_id)?;
    if let Err(err) = state
        .replay_cache
        .validate_and_record(&req.request_id, req.timestamp)
    {
        state
            .metrics
            .replay_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(err);
    }

    let client = state.repo.get_client(&req.client_id).await?;
    verify_mtls_identity(&state, peer_fp, &client)?;

    let req_payload = canonical_authorize_request_payload(
        &req.client_id,
        &req.resource_id,
        req.key_version,
        &req.wrapped_dek,
        &req.agent_ephemeral_pubkey,
        &req.request_id,
        req.timestamp,
    );
    if let Err(err) = verify_client_signature(&client, &req_payload, &req.signature) {
        state
            .metrics
            .auth_deny_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = state
            .repo
            .record_audit_log(
                "DECRYPT_DENY",
                Some(&client.client_id),
                Some(&req.resource_id),
                &format!("agent:{}", client.client_id),
                "FAILURE",
                &json!({ "reason": "invalid_signature", "request_id": req.request_id }),
            )
            .await;
        return Err(err);
    }

    ensure_client_active(
        &client,
        &state,
        Some(&req.resource_id),
        &req.request_id,
        "DECRYPT_DENY",
    )
    .await?;

    let key_record = state
        .repo
        .get_client_key(&client.client_id, req.key_version)
        .await?;

    if key_record.status == KeyStatus::Revoked {
        state
            .metrics
            .auth_deny_total
            .fetch_add(1, Ordering::Relaxed);
        let now = now_rfc3339();
        let auth_id = format!("auth_{}", Uuid::now_v7());
        let _ = state
            .repo
            .record_authorization(
                &auth_id,
                &client.client_id,
                &req.resource_id,
                req.key_version,
                &req.request_id,
                "DENY",
                Some("KEY_REVOKED"),
                &now,
                &now,
            )
            .await;
        let _ = state
            .repo
            .record_audit_log(
                "DECRYPT_DENY",
                Some(&client.client_id),
                Some(&req.resource_id),
                &format!("agent:{}", client.client_id),
                "FAILURE",
                &json!({ "reason": "KEY_REVOKED", "key_version": req.key_version, "request_id": req.request_id }),
            )
            .await;
        return Err(CoreError::forbidden(
            "KEY_REVOKED",
            format!("key version {} has been revoked", req.key_version),
        ));
    }

    let wrapped_dek_bytes: [u8; WRAPPED_DEK_LEN] = B64
        .decode(req.wrapped_dek.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CoreError::bad_request("INVALID_REQUEST", "wrapped_dek must be base64 of 40 bytes")
        })?;

    let agent_eph_pubkey: [u8; 32] = B64
        .decode(req.agent_ephemeral_pubkey.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CoreError::bad_request(
                "INVALID_REQUEST",
                "agent_ephemeral_pubkey must be base64 of 32 bytes",
            )
        })?;

    let kek = state
        .master_key
        .unwrap_kek(&key_record.wrapped_kek)
        .map_err(|e| CoreError::Internal(format!("KEK unwrap failed: {e}")))?;

    let dek = kek.unwrap_dek(&wrapped_dek_bytes).map_err(|_| {
        CoreError::bad_request(
            "INVALID_WRAPPED_DEK",
            "wrapped_dek could not be unwrapped with the specified key_version",
        )
    })?;

    let (core_eph_pub, transport_wrapped_dek) = wrap_dek_for_transport(
        &dek,
        &agent_eph_pubkey,
        &client.client_id,
        &req.resource_id,
        &req.request_id,
    )
    .map_err(|e| CoreError::Internal(format!("transport wrap failed: {e}")))?;

    let authorization_id = format!("auth_{}", Uuid::now_v7());
    let now_dt = Utc::now();
    let issued_at = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let expires_at = (now_dt + Duration::seconds(state.auth_lease_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let core_eph_b64 = B64.encode(core_eph_pub);
    let transport_wrapped_b64 = B64.encode(transport_wrapped_dek);

    let resp_payload = canonical_authorize_response_payload(
        &authorization_id,
        &client.client_id,
        &req.resource_id,
        req.key_version,
        &req.request_id,
        &expires_at,
        &core_eph_b64,
        &transport_wrapped_b64,
    );
    let core_sig = state.core_signing_key.sign(&resp_payload);

    state
        .repo
        .record_authorization(
            &authorization_id,
            &client.client_id,
            &req.resource_id,
            req.key_version,
            &req.request_id,
            "ALLOW",
            None,
            &issued_at,
            &expires_at,
        )
        .await?;

    state
        .repo
        .record_audit_log(
            "DECRYPT_ALLOW",
            Some(&client.client_id),
            Some(&req.resource_id),
            &format!("agent:{}", client.client_id),
            "SUCCESS",
            &json!({
                "authorization_id": authorization_id,
                "key_version": req.key_version,
                "request_id": req.request_id,
                "expires_at": expires_at,
            }),
        )
        .await?;

    state
        .metrics
        .auth_allow_total
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(DecryptAuthorizeResponse {
        authorized: true,
        authorization_id,
        expires_at,
        algorithm: Algorithm::Aes256Gcm,
        core_ephemeral_pubkey: core_eph_b64,
        transport_wrapped_dek: transport_wrapped_b64,
        core_signature: B64.encode(core_sig),
    }))
}

async fn create_client(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Json(req): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<CreateClientResponse>), CoreError> {
    verify_admin_token(&state, &headers)?;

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
            "admin",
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

async fn get_client_status(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<ClientStatusResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let client = state.repo.get_client(&client_id).await?;
    let active_key_version = state.repo.get_active_key_version(&client_id).await?;

    Ok(Json(ClientStatusResponse {
        client_id: client.client_id,
        status: client.status,
        active_key_version,
        updated_at: client.updated_at,
    }))
}

async fn update_client_status(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpdateClientStatusRequest>,
) -> Result<Json<ClientStatusResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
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
            "admin",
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

async fn update_client_credentials(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpdateClientCredentialsRequest>,
) -> Result<Json<ClientSummary>, CoreError> {
    verify_admin_token(&state, &headers)?;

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
            "admin",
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

async fn rotate_client_key(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<KeyRotateRequest>,
) -> Result<Json<KeyRotateResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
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
            "admin",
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

async fn export_client_key(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<KeyExportRequest>,
) -> Result<Json<KeyExportResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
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
            "admin",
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

async fn revoke_client(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<RevokeClientRequest>,
) -> Result<Json<RevokeClientResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let updated = state.repo.revoke_client(&client_id).await?;

    state
        .repo
        .record_audit_log(
            "CLIENT_REVOKE",
            Some(&updated.client_id),
            None,
            "admin",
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

async fn admin_overview(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<DashboardOverviewResponse>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let overview = state.repo.get_dashboard_overview().await?;
    Ok(Json(overview))
}

async fn admin_metrics(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Response, CoreError> {
    verify_admin_token(&state, &headers)?;
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

async fn list_clients(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ClientSummary>>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let clients = state.repo.list_clients().await?;
    Ok(Json(clients))
}

async fn list_client_keys(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<Vec<ClientKeySummary>>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let keys = state.repo.list_client_keys(&client_id).await?;
    Ok(Json(keys))
}

async fn list_authorizations(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Query(query): Query<AuthorizationsQuery>,
) -> Result<Json<Vec<AuthorizationLogItem>>, CoreError> {
    verify_admin_token(&state, &headers)?;
    let cid = query.client_id.as_deref().filter(|s| !s.trim().is_empty());
    let limit = query.limit.unwrap_or(100);
    let offset = query.offset.unwrap_or(0);
    let items = state.repo.list_authorizations(cid, limit, offset).await?;
    Ok(Json(items))
}

async fn list_audit_logs(
    State(state): State<Arc<CoreState>>,
    headers: HeaderMap,
    Query(query): Query<AuditLogsQuery>,
) -> Result<Json<Vec<AuditLogItem>>, CoreError> {
    verify_admin_token(&state, &headers)?;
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

fn verify_admin_token(state: &CoreState, headers: &HeaderMap) -> Result<(), CoreError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CoreError::unauthorized("UNAUTHORIZED", "missing Authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| CoreError::unauthorized("UNAUTHORIZED", "invalid Authorization scheme"))?;

    let expected = state.admin_token.as_bytes();
    let provided = token.as_bytes();
    if expected.len() != provided.len() || !bool::from(expected.ct_eq(provided)) {
        return Err(CoreError::unauthorized(
            "UNAUTHORIZED",
            "invalid admin token",
        ));
    }
    Ok(())
}

fn verify_mtls_identity(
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

fn verify_client_signature(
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

async fn ensure_client_active(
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
