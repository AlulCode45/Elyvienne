use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use elyvienne_common::api::{
    AuditLogItem, AuthorizationLogItem, ClientKeySummary, ClientSummary, CreateClientRequest,
    DashboardOverviewResponse, DecryptAuthorizeRequest, KeyRotateRequest,
    UpdateClientStatusRequest,
};
use elyvienne_common::domain::{Algorithm, ClientStatus, KeyStatus};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{
    DEFAULT_CHUNK_SIZE, EncryptParams, MasterKey, SigningKeyPair, TransportEphemeralKeyPair,
    canonical_authorize_request_payload, encrypt_bytes,
};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

const ADMIN_TOKEN: &str = "dash-admin-secret";

async fn setup_app() -> (axum::Router, Arc<CoreState>) {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let state = Arc::new(CoreState {
        repo,
        master_key: MasterKey::generate(),
        core_signing_key: SigningKeyPair::generate(),
        admin_token: Zeroizing::new(ADMIN_TOKEN.to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 30,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());
    (app, state)
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
    bearer: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(tok) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req_body = match body {
        Some(v) => Body::from(serde_json::to_vec(&v).unwrap()),
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(b.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn dashboard_static_assets_and_security_headers() {
    let (app, _) = setup_app().await;

    let (status, headers, _) = send(&app, "GET", "/", None, None).await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/dashboard");

    for (path, expected_ct) in [
        ("/dashboard", "text/html; charset=utf-8"),
        ("/dashboard/style.css", "text/css; charset=utf-8"),
        ("/dashboard/app.js", "application/javascript; charset=utf-8"),
    ] {
        let (status, headers, bytes) = send(&app, "GET", path, None, None).await;
        assert_eq!(status, StatusCode::OK, "failed on {path}");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            expected_ct
        );
        assert!(headers.get(header::CONTENT_SECURITY_POLICY).is_some());
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert!(!bytes.is_empty());
    }
}

#[tokio::test]
async fn admin_read_endpoints_require_bearer_token() {
    let (app, _) = setup_app().await;

    for uri in [
        "/api/v1/admin/overview",
        "/api/v1/clients",
        "/api/v1/clients/c1/keys",
        "/api/v1/authorizations",
        "/api/v1/audit-logs",
    ] {
        let (status, _, _) = send(&app, "GET", uri, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "missing auth on {uri}");

        let (status, _, _) = send(&app, "GET", uri, None, Some("wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong auth on {uri}");
    }
}

#[tokio::test]
async fn dashboard_overview_clients_keys_authorizations_and_audit_logs_e2e() {
    let (app, state) = setup_app().await;
    let signer1 = SigningKeyPair::generate();
    let signer2 = SigningKeyPair::generate();

    // Register 2 clients
    for (cid, name, fp, signer) in [
        (
            "client_alpha",
            "Alpha Site",
            "1111111111111111111111111111111111111111111111111111111111111111",
            &signer1,
        ),
        (
            "client_beta",
            "Beta Site",
            "2222222222222222222222222222222222222222222222222222222222222222",
            &signer2,
        ),
    ] {
        let req = CreateClientRequest {
            client_id: cid.to_string(),
            name: name.to_string(),
            mtls_cert_sha256: fp.to_string(),
            ed25519_public_key: hex::encode(signer.public_key_bytes()),
            expires_at: None,
        };
        let (st, _, _) = send(
            &app,
            "POST",
            "/api/v1/clients",
            Some(serde_json::to_value(req).unwrap()),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Authorize 1 decryption for client_alpha
    let key_rec = state.repo.get_client_key("client_alpha", 1).await.unwrap();
    let kek = state.master_key.unwrap_kek(&key_rec.wrapped_kek).unwrap();
    let (hdr, _) = encrypt_bytes(
        b"hello",
        &kek,
        &EncryptParams {
            client_id: "client_alpha".to_string(),
            resource_id: "/index.html".to_string(),
            content_type: "text/html".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();

    let eph = TransportEphemeralKeyPair::generate();
    let req_id = Uuid::now_v7().to_string();
    let ts = Utc::now().timestamp();
    let wrapped_dek_b64 = B64.encode(hdr.wrapped_dek);
    let eph_b64 = B64.encode(eph.public_key_bytes());
    let payload = canonical_authorize_request_payload(
        "client_alpha",
        "/index.html",
        1,
        &wrapped_dek_b64,
        &eph_b64,
        &req_id,
        ts,
    );
    let dec_req = DecryptAuthorizeRequest {
        client_id: "client_alpha".to_string(),
        resource_id: "/index.html".to_string(),
        key_version: 1,
        wrapped_dek: wrapped_dek_b64,
        agent_ephemeral_pubkey: eph_b64,
        request_id: req_id,
        timestamp: ts,
        signature: B64.encode(signer1.sign(&payload)),
    };
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/v1/decrypt/authorize",
        Some(serde_json::to_value(dec_req).unwrap()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Suspend client_beta
    let (st, _, _) = send(
        &app,
        "PATCH",
        "/api/v1/clients/client_beta/status",
        Some(
            serde_json::to_value(UpdateClientStatusRequest {
                status: ClientStatus::Suspended,
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Rotate client_alpha key (normal)
    let (st, _, _) = send(
        &app,
        "POST",
        "/api/v1/clients/client_alpha/keys/rotate",
        Some(serde_json::to_value(KeyRotateRequest { emergency: false }).unwrap()),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Verify /api/v1/admin/overview
    let (st, _, bytes) = send(
        &app,
        "GET",
        "/api/v1/admin/overview",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let overview: DashboardOverviewResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(overview.total_clients, 2);
    assert_eq!(overview.active_clients, 1);
    assert_eq!(overview.suspended_clients, 1);
    assert_eq!(overview.revoked_clients, 0);
    assert_eq!(overview.total_authorizations, 1);
    assert_eq!(overview.successful_decryptions, 1);
    assert_eq!(overview.failed_authorizations, 0);
    assert_eq!(overview.key_rotations_count, 1);

    // 2. Verify /api/v1/clients
    let (st, _, bytes) = send(&app, "GET", "/api/v1/clients", None, Some(ADMIN_TOKEN)).await;
    assert_eq!(st, StatusCode::OK);
    let clients: Vec<ClientSummary> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(clients.len(), 2);
    let alpha = clients
        .iter()
        .find(|c| c.client_id == "client_alpha")
        .unwrap();
    assert_eq!(alpha.active_key_version, 2);
    assert_eq!(alpha.status, ClientStatus::Active);

    // 3. Verify /api/v1/clients/client_alpha/keys (no wrapped_kek leaked)
    let (st, _, bytes) = send(
        &app,
        "GET",
        "/api/v1/clients/client_alpha/keys",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&bytes).contains("wrapped_kek"));
    let keys: Vec<ClientKeySummary> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].key_version, 2);
    assert_eq!(keys[0].status, KeyStatus::Active);
    assert_eq!(keys[1].key_version, 1);
    assert_eq!(keys[1].status, KeyStatus::DecryptOnly);

    // 4. Verify /api/v1/authorizations filtering
    let (st, _, bytes) = send(
        &app,
        "GET",
        "/api/v1/authorizations?client_id=client_alpha",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auths: Vec<AuthorizationLogItem> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].decision, "ALLOW");

    // 5. Verify /api/v1/audit-logs filtering
    let (st, _, bytes) = send(
        &app,
        "GET",
        "/api/v1/audit-logs?event_type=KEY_ROTATE",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let logs: Vec<AuditLogItem> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].client_id.as_deref(), Some("client_alpha"));

    // 6. Verify pagination (limit + offset) on /api/v1/audit-logs
    let (st, _, bytes_p1) = send(
        &app,
        "GET",
        "/api/v1/audit-logs?limit=2&offset=0",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page1: Vec<AuditLogItem> = serde_json::from_slice(&bytes_p1).unwrap();
    assert_eq!(page1.len(), 2);

    let (st, _, bytes_p2) = send(
        &app,
        "GET",
        "/api/v1/audit-logs?limit=2&offset=2",
        None,
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page2: Vec<AuditLogItem> = serde_json::from_slice(&bytes_p2).unwrap();
    assert!(!page2.is_empty());
    assert_ne!(page1[0].id, page2[0].id);
}
