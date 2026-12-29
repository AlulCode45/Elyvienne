use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use elyvienne_common::api::{AuditChainVerificationResponse, ClientPolicyDto};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::policy::{cidr_matches, evaluate_policy, validate_cidr};
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::siem::{SiemEvent, SiemWebhookNotifier, hmac_sha256};
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{
    ClientKek, DataEncryptionKey, MasterKey, SigningKeyPair, canonical_authorize_request_payload,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

async fn setup_state() -> (Arc<CoreState>, Router) {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let state = Arc::new(CoreState {
        repo,
        master_key: MasterKey::generate(),
        core_signing_key: SigningKeyPair::generate(),
        admin_token: Zeroizing::new("v3-p2-admin".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 60,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());
    (state, app)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json");
    if let Some(t) = token {
        builder = builder.header("Authorization", format!("Bearer {t}"));
    }
    let req_body = match body {
        Some(v) => Body::from(serde_json::to_vec(&v).unwrap()),
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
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
async fn audit_chain_verification_detects_tampering() {
    let (state, app) = setup_state().await;

    // Emit multiple audit events
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients",
        Some("v3-p2-admin"),
        Some(json!({
            "client_id": "audit_c1",
            "name": "Audit Client",
            "mtls_cert_sha256": "a".repeat(64),
            "ed25519_public_key": "b".repeat(64),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/clients/audit_c1/keys/rotate",
        Some("v3-p2-admin"),
        Some(json!({ "emergency": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Chain must verify as valid
    let (st, body) = send_json(
        &app,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some("v3-p2-admin"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let report: AuditChainVerificationResponse = serde_json::from_value(body).unwrap();
    assert!(report.valid);
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.verified_entries, 2);
    assert!(report.head_hash.is_some());

    // 2. Tamper directly with SQLite row 1
    sqlx::query("UPDATE audit_logs SET detail_json = '{\"tampered\":true}' WHERE id = 1")
        .execute(state.repo.pool())
        .await
        .unwrap();

    let (st, body) = send_json(
        &app,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some("v3-p2-admin"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let broken: AuditChainVerificationResponse = serde_json::from_value(body).unwrap();
    assert!(!broken.valid);
    assert_eq!(broken.broken_at_id, Some(1));
}

#[tokio::test]
async fn abac_policy_engine_enforces_cidr_prefix_and_hours() {
    // Unit checks for CIDR and time window wrap-around
    assert!(validate_cidr("10.20.0.0/16"));
    assert!(validate_cidr("2001:db8::/32"));
    assert!(!validate_cidr("10.20.0.0/99"));

    assert!(cidr_matches(
        IpAddr::V4(Ipv4Addr::new(10, 20, 5, 9)),
        "10.20.0.0/16"
    ));
    assert!(!cidr_matches(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        "10.20.0.0/16"
    ));
    assert!(cidr_matches(
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        "2001:db8::/32"
    ));

    let wrap_policy = ClientPolicyDto {
        client_id: "c".to_string(),
        allowed_cidrs: vec!["10.0.0.0/8".to_string()],
        allowed_resource_prefixes: vec!["/public/".to_string()],
        allowed_utc_start_hour: Some(22),
        allowed_utc_end_hour: Some(4),
        updated_at: String::new(),
    };
    assert!(
        evaluate_policy(
            &wrap_policy,
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            "/public/app.js",
            23
        )
        .is_ok()
    );
    assert_eq!(
        evaluate_policy(
            &wrap_policy,
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            "/public/app.js",
            12
        )
        .unwrap_err()
        .0,
        "POLICY_TIME_WINDOW_DENIED"
    );

    // End-to-end HTTP enforcement
    let (state, app) = setup_state().await;
    let agent_signer = SigningKeyPair::generate();
    let client_id = "policy_c1";

    state
        .repo
        .create_client(
            client_id,
            "Policy Client",
            &"c".repeat(64),
            &hex::encode(agent_signer.public_key_bytes()),
            None,
            &state.master_key,
        )
        .await
        .unwrap();

    let (st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/clients/{client_id}/policy"),
        Some("v3-p2-admin"),
        Some(json!({
            "allowed_cidrs": ["10.0.0.0/8"],
            "allowed_resource_prefixes": ["/public/"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let key_rec = state.repo.get_client_key(client_id, 1).await.unwrap();
    let kek: ClientKek = state.master_key.unwrap_kek(&key_rec.wrapped_kek).unwrap();
    let dek = DataEncryptionKey::generate();
    let wrapped_dek = kek.wrap_dek(&dek).unwrap();
    let wrapped_dek_b64 = B64.encode(wrapped_dek);
    let eph_b64 = B64.encode([7u8; 32]);

    let make_auth_req = |resource_id: &str, xff: &str| {
        let req_id = Uuid::now_v7().to_string();
        let ts = Utc::now().timestamp();
        let payload = canonical_authorize_request_payload(
            client_id,
            resource_id,
            1,
            &wrapped_dek_b64,
            &eph_b64,
            &req_id,
            ts,
        );
        let sig = B64.encode(agent_signer.sign(&payload));
        let body = json!({
            "client_id": client_id,
            "resource_id": resource_id,
            "key_version": 1,
            "wrapped_dek": wrapped_dek_b64,
            "agent_ephemeral_pubkey": eph_b64,
            "request_id": req_id,
            "timestamp": ts,
            "signature": sig,
        });
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/decrypt/authorize")
            .header("Content-Type", "application/json")
            .header("X-Forwarded-For", xff)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };

    // Denied by CIDR
    let resp = app
        .clone()
        .oneshot(make_auth_req("/public/index.html", "192.168.1.50"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Denied by resource prefix
    let resp = app
        .clone()
        .oneshot(make_auth_req("/secret/keys.json", "10.1.2.3"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Allowed when both CIDR & prefix match
    let resp = app
        .oneshot(make_auth_req("/public/index.html", "10.1.2.3"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn siem_webhook_notifier_delivers_hmac_signed_event() {
    type CapturedWebhook = Arc<Mutex<Option<(String, Vec<u8>)>>>;
    let captured: CapturedWebhook = Arc::new(Mutex::new(None));
    let cap_clone = captured.clone();

    let webhook_app = Router::new().route(
        "/siem",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let cap = cap_clone.clone();
            async move {
                let sig = headers
                    .get("X-Elyvienne-Signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                *cap.lock().unwrap() = Some((sig, body.to_vec()));
                Json(json!({ "ok": true }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_app).await;
    });

    let secret = "siem-super-secret";
    let notifier =
        SiemWebhookNotifier::new(format!("http://{addr}/siem"), Some(secret.to_string()));
    let event = SiemEvent {
        event_type: "CLIENT_REVOKE".to_string(),
        client_id: Some("c_siem".to_string()),
        resource_id: None,
        actor: "admin".to_string(),
        outcome: "SUCCESS".to_string(),
        detail: json!({ "reason": "compromised" }),
        timestamp: "2026-12-29T02:00:00Z".to_string(),
    };

    notifier.send_event(&event).await.unwrap();

    let (sig, raw_body) = captured.lock().unwrap().clone().unwrap();
    let expected_sig = format!(
        "sha256={}",
        hex::encode(hmac_sha256(secret.as_bytes(), &raw_body))
    );
    assert_eq!(sig, expected_sig);

    handle.abort();
}
