use elyvienne_agent::cache::AuthCache;
use elyvienne_agent::core_client::{CoreClient, spawn_revocation_listener};
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight, build_agent_router};
use elyvienne_common::api::RevocationEvent;
use elyvienne_common::domain::{Algorithm, ClientStatus};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{
    DEFAULT_CHUNK_SIZE, EncryptParams, MasterKey, SigningKeyPair, encrypt_bytes,
};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "client_phase8";
const CLIENT_FP: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

async fn setup_core_and_site(
    site_dir: &Path,
) -> (
    std::net::SocketAddr,
    Arc<CoreState>,
    [u8; 32],
    SigningKeyPair,
    tokio::task::JoinHandle<()>,
) {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    repo.create_client(
        CLIENT_ID,
        "Phase 8 Site",
        CLIENT_FP,
        &hex::encode(agent_signer.public_key_bytes()),
        None,
        &master_key,
    )
    .await
    .unwrap();

    let key_rec = repo.get_client_key(CLIENT_ID, 1).await.unwrap();
    let kek = master_key.unwrap_kek(&key_rec.wrapped_kek).unwrap();
    let (_hdr, enc) = encrypt_bytes(
        b"<h1>Phase 8 Live Content</h1>",
        &kek,
        &EncryptParams {
            client_id: CLIENT_ID.to_string(),
            resource_id: "/index.html".to_string(),
            content_type: "text/html".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();
    fs::write(site_dir.join("index.html.enc"), enc).unwrap();

    let state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token: Zeroizing::new("admin-p8".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 60,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (addr, state, core_pub, agent_signer, handle)
}

#[tokio::test]
async fn single_flight_coalesces_concurrent_cold_cache_requests() {
    let tmp = TempDir::new().unwrap();
    let (core_addr, core_state, core_pub, agent_signer, core_handle) =
        setup_core_and_site(tmp.path()).await;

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
        auth_cache: AuthCache::new(64, 30),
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
    let url = format!("http://{agent_addr}/");

    let mut tasks = Vec::with_capacity(25);
    for _ in 0..25 {
        let v = visitor.clone();
        let u = url.clone();
        tasks.push(tokio::spawn(async move {
            let resp = v.get(&u).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                resp.bytes().await.unwrap().as_ref(),
                b"<h1>Phase 8 Live Content</h1>"
            );
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // Only 1 Core authorization call should have occurred due to single-flight coalescing
    assert_eq!(
        core_state.metrics.auth_allow_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        agent_state
            .metrics
            .cache_misses_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        agent_state.metrics.cache_hits_total.load(Ordering::Relaxed),
        24
    );

    core_handle.abort();
    agent_handle.abort();
}

#[tokio::test]
async fn sse_revocation_push_invalidates_agent_cache_immediately() {
    let tmp = TempDir::new().unwrap();
    let (core_addr, core_state, core_pub, agent_signer, core_handle) =
        setup_core_and_site(tmp.path()).await;

    let core_client = CoreClient::new(
        format!("http://{core_addr}"),
        CLIENT_ID.to_string(),
        agent_signer,
        core_pub,
        Duration::from_secs(5),
        None,
    )
    .unwrap();

    // Long cache TTL (60s) — would stay cached if SSE didn't push revocation
    let agent_state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: tmp.path().to_path_buf(),
        core_client,
        auth_cache: AuthCache::new(64, 60),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    let sse_handle = spawn_revocation_listener(agent_state.clone());

    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(agent_state.clone());
    let agent_handle = tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    // Give SSE listener a moment to subscribe
    tokio::time::sleep(Duration::from_millis(100)).await;

    let visitor = reqwest::Client::new();
    let url = format!("http://{agent_addr}/");

    // 1. Warm the cache (200 OK)
    let r1 = visitor.get(&url).send().await.unwrap();
    assert_eq!(r1.status(), reqwest::StatusCode::OK);

    // 2. Suspend client in Core DB + broadcast revocation event (simulating PATCH/POST admin endpoint)
    core_state
        .repo
        .update_client_status(CLIENT_ID, ClientStatus::Suspended)
        .await
        .unwrap();
    let _ = core_state.revocation_tx.send(RevocationEvent {
        client_id: CLIENT_ID.to_string(),
        reason: "CLIENT_SUSPENDED".to_string(),
        key_version: None,
    });

    // 3. Wait briefly for SSE delivery -> Agent must immediately reject with 403
    tokio::time::sleep(Duration::from_millis(150)).await;
    let r2 = visitor.get(&url).send().await.unwrap();
    assert_eq!(r2.status(), reqwest::StatusCode::FORBIDDEN);

    sse_handle.abort();
    core_handle.abort();
    agent_handle.abort();
}
