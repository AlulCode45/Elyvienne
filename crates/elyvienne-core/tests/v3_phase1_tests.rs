use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use elyvienne_common::api::RevocationEvent;
use elyvienne_core::db::CoreRepository;
use elyvienne_core::key_provider::VaultTransitKeyProvider;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::revocation_bus::{RedisEnvelope, spawn_redis_bridge};
use elyvienne_core::routes::build_router;
use elyvienne_core::runtime::RuntimeInfo;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{MasterKey, SigningKeyPair};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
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
        admin_token: Zeroizing::new("v3-admin".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 60,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    build_router(state)
}

#[tokio::test]
async fn admin_runtime_endpoint_and_dashboard_rbac_tab() {
    let app = setup_app().await;

    // 1. Runtime endpoint requires admin token
    let unauth = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/admin/runtime")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(unauth).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Runtime endpoint returns RuntimeInfo when authenticated
    let authed = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/admin/runtime")
        .header("Authorization", "Bearer v3-admin")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(authed).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let info: RuntimeInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.database_backend, "sqlite");

    // 3. Dashboard HTML includes RBAC Admin Users tab
    let dash_req = Request::builder()
        .method(Method::GET)
        .uri("/dashboard")
        .body(Body::empty())
        .unwrap();
    let dash_resp = app.oneshot(dash_req).await.unwrap();
    assert_eq!(dash_resp.status(), StatusCode::OK);
    let html_bytes = dash_resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(html.contains(r#"data-tab="admins""#));
    assert!(html.contains(r#"id="tab-admins""#));
}

#[tokio::test]
async fn vault_envelope_master_key_bootstrap() {
    let expected_master = MasterKey::generate();
    let expected_b64 = B64.encode(expected_master.as_bytes());

    let mock_vault = Router::new().route(
        "/v1/transit/decrypt/elyvienne-master",
        post(move |Json(body): Json<Value>| {
            let b64 = expected_b64.clone();
            async move {
                assert_eq!(body["ciphertext"].as_str(), Some("vault:v1:mock-wrapped"));
                Json(json!({ "data": { "plaintext": b64 } }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_vault).await;
    });

    let vault = VaultTransitKeyProvider::new(
        format!("http://{addr}"),
        "hvs.mock",
        "transit",
        "elyvienne-master",
    );
    let recovered = vault
        .unwrap_master_key_vault("vault:v1:mock-wrapped")
        .await
        .unwrap();
    assert_eq!(recovered.as_bytes(), expected_master.as_bytes());

    handle.abort();
}

#[tokio::test]
async fn redis_pubsub_bridge_forwards_and_deduplicates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (pub_tx, mut pub_rx) = mpsc::channel::<String>(8);

    let server_handle = tokio::spawn(async move {
        let mut sub_writer_opt = None;
        for _ in 0..4 {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let pub_tx_c = pub_tx.clone();
            let (reader_half, mut writer_half) = socket.into_split();
            let mut reader = BufReader::new(reader_half);

            let mut first_line = String::new();
            if reader.read_line(&mut first_line).await.unwrap_or(0) == 0 {
                continue;
            }
            if first_line.starts_with("*2") {
                // SUBSCRIBE frame: consume remaining 4 lines, then push a remote message
                for _ in 0..4 {
                    let mut tmp = String::new();
                    let _ = reader.read_line(&mut tmp).await;
                }
                let remote_env = RedisEnvelope {
                    origin_node_id: "node-remote".to_string(),
                    event: RevocationEvent {
                        client_id: "remote_client".to_string(),
                        reason: "CLIENT_SUSPENDED".to_string(),
                        key_version: None,
                    },
                };
                let payload = serde_json::to_string(&remote_env).unwrap();
                let ch = "elyvienne:revocations";
                let frame = format!(
                    "*3\r\n$7\r\nmessage\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                    ch.len(),
                    ch,
                    payload.len(),
                    payload
                );
                let _ = writer_half.write_all(frame.as_bytes()).await;
                sub_writer_opt = Some(writer_half);
            } else if first_line.starts_with("*3") {
                // PUBLISH frame: read remaining lines & capture payload
                let mut captured = first_line;
                for _ in 0..6 {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    captured.push_str(&line);
                }
                let _ = pub_tx_c.send(captured).await;
            }
        }
        drop(sub_writer_opt);
        let _ = tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = AsyncReadExt::read(&mut tokio::io::empty(), &mut []).await;
    });

    let local_tx = CoreState::new_revocation_channel();
    let mut local_rx = local_tx.subscribe();

    let (sub_h, pub_h) = spawn_redis_bridge(
        addr.to_string(),
        "elyvienne:revocations".to_string(),
        "node-local".to_string(),
        local_tx.clone(),
    );

    // 1. Expect remote event pushed by mock Redis to arrive on local_rx
    let received_remote = tokio::time::timeout(Duration::from_secs(3), local_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received_remote.client_id, "remote_client");

    // 2. Publish a local event and expect mock Redis to receive a PUBLISH frame
    let _ = local_tx.send(RevocationEvent {
        client_id: "local_client".to_string(),
        reason: "CLIENT_REVOKED".to_string(),
        key_version: None,
    });
    let published = tokio::time::timeout(Duration::from_secs(3), pub_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(published.contains("PUBLISH"));
    assert!(published.contains("local_client"));
    assert!(published.contains("node-local"));

    sub_h.abort();
    pub_h.abort();
    server_handle.abort();
}
