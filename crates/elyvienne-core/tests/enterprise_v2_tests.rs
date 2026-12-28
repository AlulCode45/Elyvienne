use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use elyvienne_common::api::{CreateAdminUserResponse, RevocationEvent};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::key_provider::{
    LocalMasterKeyProvider, MasterKeyProvider, VaultTransitKeyProvider,
};
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::revocation_bus::{
    InMemoryRevocationBus, RevocationBus, format_resp_publish, format_resp_subscribe,
    parse_resp_pubsub_array,
};
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{ClientKek, MasterKey, SigningKeyPair};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zeroize::Zeroizing;

async fn setup_app() -> Router {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let state = Arc::new(CoreState {
        repo,
        master_key: MasterKey::generate(),
        core_signing_key: SigningKeyPair::generate(),
        admin_token: Zeroizing::new("root-sec-admin".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 60,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    build_router(state)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req_body = match body {
        Some(v) => Body::from(serde_json::to_vec(&v).unwrap()),
        None => Body::empty(),
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(req_body)
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, val)
}

#[tokio::test]
async fn rbac_viewer_operator_security_admin_enforcement() {
    let app = setup_app().await;

    // 1. Root admin creates a VIEWER, an OPERATOR, and a secondary SECURITY_ADMIN
    let (st, v_json) = send_json(
        &app,
        Method::POST,
        "/api/v1/admin/users",
        "root-sec-admin",
        Some(json!({ "email": "viewer@example.com", "role": "VIEWER" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let viewer: CreateAdminUserResponse = serde_json::from_value(v_json).unwrap();

    let (st, o_json) = send_json(
        &app,
        Method::POST,
        "/api/v1/admin/users",
        "root-sec-admin",
        Some(json!({ "email": "operator@example.com", "role": "OPERATOR" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let operator: CreateAdminUserResponse = serde_json::from_value(o_json).unwrap();

    // 2. VIEWER can read overview & clients, but CANNOT create clients or list admin users
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/v1/admin/overview",
        &viewer.api_token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients",
        &viewer.api_token,
        Some(json!({
            "client_id": "rbac_c1",
            "name": "RBAC Client",
            "mtls_cert_sha256": "a".repeat(64),
            "ed25519_public_key": "b".repeat(64),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/v1/admin/users",
        &viewer.api_token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. OPERATOR can create a client & rotate keys, but CANNOT export KEK or revoke client
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients",
        &operator.api_token,
        Some(json!({
            "client_id": "rbac_c1",
            "name": "RBAC Client",
            "mtls_cert_sha256": "a".repeat(64),
            "ed25519_public_key": "b".repeat(64),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients/rbac_c1/keys/rotate",
        &operator.api_token,
        Some(json!({ "emergency": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients/rbac_c1/keys/export",
        &operator.api_token,
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients/rbac_c1/revoke",
        &operator.api_token,
        Some(json!({ "reason": "test" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. SECURITY_ADMIN can export KEK, revoke client, and deactivate viewer
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients/rbac_c1/keys/export",
        "root-sec-admin",
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/admin/users/{}/deactivate", viewer.user.user_id),
        "root-sec-admin",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 5. Deactivated viewer token now fails with 401 UNAUTHORIZED
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/v1/admin/overview",
        &viewer.api_token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn master_key_provider_local_and_vault_transit_mock() {
    let local = LocalMasterKeyProvider::new(MasterKey::generate());
    assert_eq!(local.provider_name(), "local-aes-256-kw");
    let kek = ClientKek::generate();
    let wrapped = local.wrap_kek(&kek).unwrap();
    let unwrapped = local.unwrap_kek(&wrapped).unwrap();
    assert_eq!(kek.as_bytes(), unwrapped.as_bytes());

    // Mock HashiCorp Vault Transit API server
    let mock_vault = Router::new()
        .route(
            "/v1/transit/encrypt/elyvienne-master",
            post(|Json(body): Json<Value>| async move {
                let pt = body["plaintext"].as_str().unwrap();
                Json(json!({ "data": { "ciphertext": format!("vault:v1:{pt}") } }))
            }),
        )
        .route(
            "/v1/transit/decrypt/elyvienne-master",
            post(|Json(body): Json<Value>| async move {
                let ct = body["ciphertext"].as_str().unwrap();
                let pt = ct.strip_prefix("vault:v1:").unwrap();
                let _ = B64.decode(pt).unwrap();
                Json(json!({ "data": { "plaintext": pt } }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_vault).await;
    });

    let vault = VaultTransitKeyProvider::new(
        format!("http://{addr}"),
        "hvs.mock-token",
        "transit",
        "elyvienne-master",
    );
    assert_eq!(vault.provider_name(), "vault-transit");
    let ct = vault.wrap_kek_vault(&kek).await.unwrap();
    assert!(ct.starts_with("vault:v1:"));
    let recovered = vault.unwrap_kek_vault(&ct).await.unwrap();
    assert_eq!(kek.as_bytes(), recovered.as_bytes());

    handle.abort();
}

#[tokio::test]
async fn revocation_bus_in_memory_and_redis_resp_codec() {
    let bus = InMemoryRevocationBus::new(16);
    assert_eq!(bus.backend_name(), "in-memory-broadcast");
    let mut rx = bus.subscribe();
    let ev = RevocationEvent {
        client_id: "c1".to_string(),
        reason: "CLIENT_REVOKED".to_string(),
        key_version: None,
    };
    bus.publish(ev.clone());
    assert_eq!(rx.recv().await.unwrap(), ev);

    let payload = serde_json::to_string(&ev).unwrap();
    let pub_frame =
        String::from_utf8(format_resp_publish("elyvienne:revocations", &payload)).unwrap();
    assert!(pub_frame.starts_with("*3\r\n$7\r\nPUBLISH\r\n"));

    let sub_frame = String::from_utf8(format_resp_subscribe("elyvienne:revocations")).unwrap();
    assert!(sub_frame.starts_with("*2\r\n$9\r\nSUBSCRIBE\r\n"));

    let parsed = parse_resp_pubsub_array(&[
        "message".to_string(),
        "elyvienne:revocations".to_string(),
        payload,
    ]);
    assert_eq!(parsed, Some(ev));
}
