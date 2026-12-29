use super::auth::{ensure_client_active, verify_client_signature, verify_mtls_identity};
use crate::db::now_rfc3339;
use crate::error::CoreError;
use crate::policy::evaluate_policy;
use crate::state::CoreState;
use crate::tls::PeerCertFingerprint;
use axum::Json;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration, Timelike, Utc};
use elyvienne_common::api::{
    AuthenticateRequest, AuthenticateResponse, DecryptAuthorizeRequest, DecryptAuthorizeResponse,
    RevocationEvent,
};
use elyvienne_common::domain::{Algorithm, KeyStatus};
use elyvienne_crypto::{
    WRAPPED_DEK_LEN, canonical_authenticate_payload, canonical_authorize_request_payload,
    canonical_authorize_response_payload, canonical_events_payload, wrap_dek_for_transport,
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration as StdDuration;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct AgentEventsQuery {
    pub client_id: String,
    pub request_id: String,
    pub timestamp: i64,
    pub signature: String,
}

pub(super) async fn agent_authenticate(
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

pub(super) async fn agent_events(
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

pub(super) async fn decrypt_authorize(
    State(state): State<Arc<CoreState>>,
    peer_fp: Option<Extension<PeerCertFingerprint>>,
    peer_addr: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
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

    if let Some(policy) = state.repo.get_client_policy(&client.client_id).await? {
        let resolved_ip = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|ip_str| ip_str.trim().parse::<std::net::IpAddr>().ok())
            .or_else(|| peer_addr.map(|Extension(ConnectInfo(sa))| sa.ip()));

        let utc_hour = Utc::now().hour() as u8;
        if let Err((code, msg)) = evaluate_policy(&policy, resolved_ip, &req.resource_id, utc_hour)
        {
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
                    &json!({ "reason": code, "detail": msg, "request_id": req.request_id }),
                )
                .await;
            return Err(CoreError::forbidden(code, msg));
        }
    }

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
