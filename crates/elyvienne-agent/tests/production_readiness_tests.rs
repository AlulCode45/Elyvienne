use elyvienne_agent::cache::AuthCache;
use elyvienne_agent::core_client::CoreClient;
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight, build_agent_router};
use elyvienne_common::domain::Algorithm;
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{
    ClientKek, DEFAULT_CHUNK_SIZE, EncHeader, EncryptParams, InMemoryDecryptor, MasterKey,
    SigningKeyPair, encrypt_bytes,
};
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "client_prod_test";
const CLIENT_FP: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ADMIN_TOKEN: &str = "prod-admin-token";

async fn start_core_with_db(
    db_url: &str,
    bind_addr: &str,
    master_key: MasterKey,
    core_signing_key: SigningKeyPair,
) -> (
    std::net::SocketAddr,
    Arc<CoreState>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let repo = CoreRepository::connect_and_migrate(db_url).await.unwrap();
    let state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token: Zeroizing::new(ADMIN_TOKEN.to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 30,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (addr, state, tx, handle)
}

async fn write_enc_asset(
    core_state: &CoreState,
    storage_root: &Path,
    rel_enc_path: &str,
    resource_id: &str,
    content_type: &str,
    key_version: u32,
    plaintext: &[u8],
) {
    let key_rec = core_state
        .repo
        .get_client_key(CLIENT_ID, key_version)
        .await
        .unwrap();
    let kek = core_state
        .master_key
        .unwrap_kek(&key_rec.wrapped_kek)
        .unwrap();
    let (_hdr, enc) = encrypt_bytes(
        plaintext,
        &kek,
        &EncryptParams {
            client_id: CLIENT_ID.to_string(),
            resource_id: resource_id.to_string(),
            content_type: content_type.to_string(),
            key_version,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();

    let dst = storage_root.join(rel_enc_path);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(dst, enc).unwrap();
}

#[test]
fn crypto_4mb_in_memory_throughput_test() {
    let kek = ClientKek::generate();
    let size = 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

    for algo in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let params = EncryptParams {
            client_id: CLIENT_ID.to_string(),
            resource_id: "/large.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            key_version: 1,
            algorithm: algo,
            chunk_size: DEFAULT_CHUNK_SIZE,
        };
        let t0 = Instant::now();
        let (_hdr, enc) = encrypt_bytes(&payload, &kek, &params).unwrap();
        let enc_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let mut cursor = Cursor::new(&enc);
        let (hdr, raw) = EncHeader::decode(&mut cursor).unwrap();
        let dek = kek.unwrap_dek(&hdr.wrapped_dek).unwrap();
        let dec = InMemoryDecryptor::new(hdr, &raw, dek);
        let pt = dec.decrypt_all_from_reader(&mut cursor).unwrap();
        let dec_elapsed = t1.elapsed();

        assert_eq!(pt.as_slice(), payload.as_slice());
        println!(
            "4 MiB {algo}: encrypt={:.2}ms, decrypt={:.2}ms",
            enc_elapsed.as_secs_f64() * 1000.0,
            dec_elapsed.as_secs_f64() * 1000.0
        );
    }
}

#[tokio::test]
async fn concurrent_load_100_requests_and_metrics_test() {
    let tmp = TempDir::new().unwrap();
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    let (core_addr, core_state, core_tx, core_handle) = start_core_with_db(
        "sqlite::memory:",
        "127.0.0.1:0",
        master_key,
        core_signing_key,
    )
    .await;

    core_state
        .repo
        .create_client(
            CLIENT_ID,
            "Load Test Site",
            CLIENT_FP,
            &hex::encode(agent_signer.public_key_bytes()),
            None,
            &core_state.master_key,
        )
        .await
        .unwrap();

    let html = b"<h1>Elyvienne Load Test</h1>";
    let css = b"body { color: #e2e8f0; }";
    let js = b"console.log('ok');";

    write_enc_asset(
        &core_state,
        tmp.path(),
        "index.html.enc",
        "/index.html",
        "text/html",
        1,
        html,
    )
    .await;
    write_enc_asset(
        &core_state,
        tmp.path(),
        "style.css.enc",
        "/style.css",
        "text/css",
        1,
        css,
    )
    .await;
    write_enc_asset(
        &core_state,
        tmp.path(),
        "app.js.enc",
        "/app.js",
        "application/javascript",
        1,
        js,
    )
    .await;

    let core_url = format!("http://{core_addr}");
    let core_client = CoreClient::new(
        core_url.clone(),
        CLIENT_ID.to_string(),
        agent_signer,
        core_pub,
        Duration::from_secs(5),
        None,
    )
    .unwrap();

    let agent_state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: tmp.path().to_path_buf(),
        core_client,
        auth_cache: AuthCache::new(64, 30),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(agent_state);
    let agent_handle = tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{agent_addr}");

    // Fire 100 requests in 4 waves of 25 concurrent requests (stays well below macOS ulimit -n 256)
    for wave in 0..4 {
        let mut tasks = Vec::with_capacity(25);
        for j in 0..25 {
            let i = wave * 25 + j;
            let c = client.clone();
            let b = base.clone();
            tasks.push(tokio::spawn(async move {
                let (path, expected): (&str, &[u8]) = match i % 3 {
                    0 => ("/", html),
                    1 => ("/style.css", css),
                    _ => ("/app.js", js),
                };
                let resp = c.get(format!("{b}{path}")).send().await.unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                assert_eq!(resp.bytes().await.unwrap().as_ref(), expected);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    // Verify Agent Prometheus metrics
    let agent_metrics = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(agent_metrics.contains("elyvienne_agent_requests_total 100"));
    assert!(agent_metrics.contains("elyvienne_agent_fail_closed_total 0"));

    // Verify Core Prometheus metrics (protected by admin token)
    let core_metrics = client
        .get(format!("{core_url}/api/v1/admin/metrics"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(core_metrics.contains("elyvienne_core_auth_allow_total "));

    let _ = core_tx.send(());
    let _ = core_handle.await;
    agent_handle.abort();
}

#[tokio::test]
async fn core_outage_and_persistent_sqlite_recovery_test() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("core_persistent.db");
    let db_url = format!("sqlite://{}", db_path.display());
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&site_dir).unwrap();

    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    let (core_addr, core_state, core_tx, core_handle) = start_core_with_db(
        &db_url,
        "127.0.0.1:0",
        master_key.clone(),
        SigningKeyPair::from_bytes(*core_signing_key.secret_bytes()),
    )
    .await;

    core_state
        .repo
        .create_client(
            CLIENT_ID,
            "Persistent Recovery Site",
            CLIENT_FP,
            &hex::encode(agent_signer.public_key_bytes()),
            None,
            &core_state.master_key,
        )
        .await
        .unwrap();

    let secret_html = b"<p>Recovered after outage</p>";
    write_enc_asset(
        &core_state,
        &site_dir,
        "index.html.enc",
        "/index.html",
        "text/html",
        1,
        secret_html,
    )
    .await;

    let core_url = format!("http://{core_addr}");
    let core_client = CoreClient::new(
        core_url,
        CLIENT_ID.to_string(),
        agent_signer,
        core_pub,
        Duration::from_secs(2),
        None,
    )
    .unwrap();

    // TTL = 0 so every request hits Core
    let agent_state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: site_dir,
        core_client,
        auth_cache: AuthCache::new(16, 0),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(agent_state);
    let agent_handle = tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    let visitor = reqwest::Client::new();
    let agent_base = format!("http://{agent_addr}");

    // 1. Healthy Core -> 200 OK
    let r1 = visitor.get(format!("{agent_base}/")).send().await.unwrap();
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    assert_eq!(r1.bytes().await.unwrap().as_ref(), secret_html);

    // 2. Gracefully stop Core (simulate outage) -> Agent fails closed with 503
    let _ = core_tx.send(());
    let _ = core_handle.await;

    let r2 = visitor.get(format!("{agent_base}/")).send().await.unwrap();
    assert_eq!(r2.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(!r2.text().await.unwrap().contains("Recovered after outage"));

    // 3. Restart Core on the SAME port with SAME SQLite file & keys -> Agent recovers automatically
    let bind_same = core_addr.to_string();
    let (_addr2, _state2, core_tx2, core_handle2) =
        start_core_with_db(&db_url, &bind_same, master_key, core_signing_key).await;

    let r3 = visitor.get(format!("{agent_base}/")).send().await.unwrap();
    assert_eq!(r3.status(), reqwest::StatusCode::OK);
    assert_eq!(r3.bytes().await.unwrap().as_ref(), secret_html);

    let _ = core_tx2.send(());
    let _ = core_handle2.await;
    agent_handle.abort();
}

#[tokio::test]
async fn concurrent_zero_downtime_rotation_and_revocation_test() {
    let tmp = TempDir::new().unwrap();
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    let (core_addr, core_state, core_tx, core_handle) = start_core_with_db(
        "sqlite::memory:",
        "127.0.0.1:0",
        master_key,
        core_signing_key,
    )
    .await;

    core_state
        .repo
        .create_client(
            CLIENT_ID,
            "Rotation Site",
            CLIENT_FP,
            &hex::encode(agent_signer.public_key_bytes()),
            None,
            &core_state.master_key,
        )
        .await
        .unwrap();

    let html = b"<h1>Zero-downtime rotation</h1>";
    write_enc_asset(
        &core_state,
        tmp.path(),
        "index.html.enc",
        "/index.html",
        "text/html",
        1,
        html,
    )
    .await;

    let core_client = CoreClient::new(
        format!("http://{core_addr}"),
        CLIENT_ID.to_string(),
        agent_signer,
        core_pub,
        Duration::from_secs(5),
        None,
    )
    .unwrap();

    let agent_state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: tmp.path().to_path_buf(),
        core_client,
        auth_cache: AuthCache::new(64, 0),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(agent_state.clone());
    let agent_handle = tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    let visitor = reqwest::Client::new();
    let base = format!("http://{agent_addr}");

    // Fire 20 concurrent requests while rotating KEK in the middle
    let mut handles = Vec::new();
    for i in 0..20 {
        let v = visitor.clone();
        let b = base.clone();
        handles.push(tokio::spawn(async move {
            let resp = v.get(format!("{b}/")).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK, "req {i} failed");
        }));
    }
    let (_prev, new_ver, _) = core_state
        .repo
        .rotate_client_key(CLIENT_ID, false, &core_state.master_key)
        .await
        .unwrap();
    assert_eq!(new_ver, 2);

    for h in handles {
        h.await.unwrap();
    }

    // Revoke client -> 10 concurrent requests must all fail closed with 403
    core_state.repo.revoke_client(CLIENT_ID).await.unwrap();
    agent_state.auth_cache.clear();

    let mut rev_handles = Vec::new();
    for _ in 0..10 {
        let v = visitor.clone();
        let b = base.clone();
        rev_handles.push(tokio::spawn(async move {
            let resp = v.get(format!("{b}/")).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        }));
    }
    for h in rev_handles {
        h.await.unwrap();
    }

    let _ = core_tx.send(());
    let _ = core_handle.await;
    agent_handle.abort();
}
