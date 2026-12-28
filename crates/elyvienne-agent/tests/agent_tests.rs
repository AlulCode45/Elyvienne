use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use elyvienne_agent::cache::AuthCache;
use elyvienne_agent::core_client::CoreClient;
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight, build_agent_router};
use elyvienne_common::domain::{Algorithm, ClientStatus};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{EncryptParams, MIN_CHUNK_SIZE, MasterKey, SigningKeyPair, encrypt_bytes};
use http_body_util::BodyExt;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "client_agent_test";
const CLIENT_FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct LiveCore {
    base_url: String,
    state: Arc<CoreState>,
    core_pub: [u8; 32],
    agent_signer: SigningKeyPair,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for LiveCore {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_live_core() -> LiveCore {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    repo.create_client(
        CLIENT_ID,
        "Agent Test Site",
        CLIENT_FP,
        &hex::encode(agent_signer.public_key_bytes()),
        None,
        &master_key,
    )
    .await
    .unwrap();

    let state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token: Zeroizing::new("admin-tok".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 30,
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

    LiveCore {
        base_url: format!("http://{addr}"),
        state,
        core_pub,
        agent_signer,
        handle,
    }
}

async fn write_encrypted_asset(
    core: &LiveCore,
    storage_root: &Path,
    rel_enc_path: &str,
    resource_id: &str,
    content_type: &str,
    plaintext: &[u8],
) {
    let key_rec = core.state.repo.get_client_key(CLIENT_ID, 1).await.unwrap();
    let kek = core
        .state
        .master_key
        .unwrap_kek(&key_rec.wrapped_kek)
        .unwrap();
    let (_hdr, enc_bytes) = encrypt_bytes(
        plaintext,
        &kek,
        &EncryptParams {
            client_id: CLIENT_ID.to_string(),
            resource_id: resource_id.to_string(),
            content_type: content_type.to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: MIN_CHUNK_SIZE,
        },
    )
    .unwrap();

    let dst = storage_root.join(rel_enc_path);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(dst, enc_bytes).unwrap();
}

fn build_agent_app(core: &LiveCore, storage_root: &Path, cache_ttl_secs: i64) -> axum::Router {
    let agent_signer = SigningKeyPair::from_bytes(*core.agent_signer.secret_bytes());
    let core_client = CoreClient::new(
        core.base_url.clone(),
        CLIENT_ID.to_string(),
        agent_signer,
        core.core_pub,
        Duration::from_secs(2),
        None,
    )
    .unwrap();

    let state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: storage_root.to_path_buf(),
        core_client,
        auth_cache: AuthCache::new(64, cache_ttl_secs),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    build_agent_router(state)
}

async fn send_agent(
    app: &axum::Router,
    method: Method,
    uri: &str,
    range: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(r) = range {
        builder = builder.header(header::RANGE, r);
    }
    let req = builder.body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn agent_decrypts_single_and_multichunk_assets_with_no_disk_writes() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();

    let html = b"<!doctype html><html><body>Elyvienne Agent</body></html>";
    write_encrypted_asset(
        &core,
        tmp.path(),
        "index.html.enc",
        "/index.html",
        "text/html; charset=utf-8",
        html,
    )
    .await;

    let multi_chunk: Vec<u8> = (0..(MIN_CHUNK_SIZE as usize * 3 + 777))
        .map(|i| (i % 251) as u8)
        .collect();
    write_encrypted_asset(
        &core,
        tmp.path(),
        "assets/data.bin.enc",
        "/assets/data.bin",
        "application/octet-stream",
        &multi_chunk,
    )
    .await;

    let agent = build_agent_app(&core, tmp.path(), 15);

    // Request "/" -> maps to index.html.enc
    let (status, headers, body) = send_agent(&agent, Method::GET, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(body, html);

    // Request multi-chunk streamed asset
    let (status, headers, body) = send_agent(&agent, Method::GET, "/assets/data.bin", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        multi_chunk.len().to_string()
    );
    assert_eq!(body, multi_chunk);

    // Ensure no plaintext files exist in storage_root
    assert!(!tmp.path().join("index.html").exists());
    assert!(!tmp.path().join("assets/data.bin").exists());
}

#[tokio::test]
async fn agent_supports_head_and_byte_range_requests() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();

    let data: Vec<u8> = (0..(MIN_CHUNK_SIZE as usize * 2 + 300))
        .map(|i| (i % 256) as u8)
        .collect();
    write_encrypted_asset(
        &core,
        tmp.path(),
        "video.bin.enc",
        "/video.bin",
        "application/octet-stream",
        &data,
    )
    .await;

    let agent = build_agent_app(&core, tmp.path(), 15);

    // HEAD
    let (status, headers, body) = send_agent(&agent, Method::HEAD, "/video.bin", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        data.len().to_string()
    );

    // Within chunk
    let (status, headers, body) =
        send_agent(&agent, Method::GET, "/video.bin", Some("bytes=10-99")).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers
            .get(header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap(),
        format!("bytes 10-99/{}", data.len())
    );
    assert_eq!(body, &data[10..=99]);

    // Cross-chunk range
    let start = MIN_CHUNK_SIZE as usize - 50;
    let end = MIN_CHUNK_SIZE as usize + 50;
    let (status, _, body) = send_agent(
        &agent,
        Method::GET,
        "/video.bin",
        Some(&format!("bytes={start}-{end}")),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, &data[start..=end]);

    // Suffix range
    let (status, _, body) = send_agent(&agent, Method::GET, "/video.bin", Some("bytes=-64")).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, &data[data.len() - 64..]);

    // Invalid range -> 416
    let (status, _, _) = send_agent(
        &agent,
        Method::GET,
        "/video.bin",
        Some(&format!("bytes={}-", data.len() + 10)),
    )
    .await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
}

#[tokio::test]
async fn agent_cache_hit_and_ttl_expiry() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();
    write_encrypted_asset(
        &core,
        tmp.path(),
        "page.html.enc",
        "/page.html",
        "text/html",
        b"cached-content",
    )
    .await;

    let agent = build_agent_app(&core, tmp.path(), 1);

    // 1st request -> hits Core
    let (s1, _, b1) = send_agent(&agent, Method::GET, "/page.html", None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1, b"cached-content");

    // 2nd rapid request -> cache hit (still only 1 DECRYPT_ALLOW log)
    let (s2, _, b2) = send_agent(&agent, Method::GET, "/page.html", None).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2, b"cached-content");

    let logs = core.state.repo.list_audit_logs(10).await.unwrap();
    let allow_count = logs
        .iter()
        .filter(|l| l.event_type == "DECRYPT_ALLOW")
        .count();
    assert_eq!(allow_count, 1);

    // Wait > 1s for TTL expiry -> 3rd request hits Core again
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (s3, _, _) = send_agent(&agent, Method::GET, "/page.html", None).await;
    assert_eq!(s3, StatusCode::OK);

    let logs_after = core.state.repo.list_audit_logs(10).await.unwrap();
    let allow_count_after = logs_after
        .iter()
        .filter(|l| l.event_type == "DECRYPT_ALLOW")
        .count();
    assert_eq!(allow_count_after, 2);
}

#[tokio::test]
async fn agent_fails_closed_on_suspension_and_unreachable_core() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();
    write_encrypted_asset(
        &core,
        tmp.path(),
        "secret.html.enc",
        "/secret.html",
        "text/html",
        b"top-secret",
    )
    .await;

    // Disable cache (ttl = 0) to test immediate Core enforcement
    let agent = build_agent_app(&core, tmp.path(), 0);

    // Suspend client on Core
    core.state
        .repo
        .update_client_status(CLIENT_ID, ClientStatus::Suspended)
        .await
        .unwrap();

    let (status, _, body) = send_agent(&agent, Method::GET, "/secret.html", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!String::from_utf8_lossy(&body).contains("top-secret"));

    // Reactivate client, then shut down Core -> must fail closed with 503
    core.state
        .repo
        .update_client_status(CLIENT_ID, ClientStatus::Active)
        .await
        .unwrap();
    core.handle.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (status, _, body) = send_agent(&agent, Method::GET, "/secret.html", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!String::from_utf8_lossy(&body).contains("top-secret"));
}

#[tokio::test]
async fn agent_rejects_corrupted_enc_and_path_traversal() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();
    write_encrypted_asset(
        &core,
        tmp.path(),
        "corrupt.html.enc",
        "/corrupt.html",
        "text/html",
        b"do-not-release-me",
    )
    .await;

    // Flip last byte (auth tag) of corrupt.html.enc
    let corrupt_path = tmp.path().join("corrupt.html.enc");
    let mut raw = fs::read(&corrupt_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    fs::write(&corrupt_path, raw).unwrap();

    let agent = build_agent_app(&core, tmp.path(), 15);

    let (status, _, body) = send_agent(&agent, Method::GET, "/corrupt.html", None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8_lossy(&body).contains("do-not-release-me"));

    // Path traversal attempt
    let (status, _, _) = send_agent(&agent, Method::GET, "/../etc/passwd", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn agent_rejects_swapped_enc_file() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();

    // Encrypt /admin.html, then place it at /public.html.enc on disk
    write_encrypted_asset(
        &core,
        tmp.path(),
        "public.html.enc",
        "/admin.html",
        "text/html",
        b"admin-only-secret",
    )
    .await;

    let agent = build_agent_app(&core, tmp.path(), 15);
    let (status, _, body) = send_agent(&agent, Method::GET, "/public.html", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let body_str = String::from_utf8_lossy(&body);
    assert!(body_str.contains("RESOURCE_ID_MISMATCH"));
    assert!(!body_str.contains("admin-only-secret"));
}

#[tokio::test]
async fn agent_spa_fallback_serves_index_for_extensionless_routes() {
    let core = start_live_core().await;
    let tmp = TempDir::new().unwrap();
    let spa_html = b"<!doctype html><html><body>SPA Root</body></html>";
    write_encrypted_asset(
        &core,
        tmp.path(),
        "index.html.enc",
        "/index.html",
        "text/html",
        spa_html,
    )
    .await;

    let agent_signer = SigningKeyPair::from_bytes(*core.agent_signer.secret_bytes());
    let core_client = CoreClient::new(
        core.base_url.clone(),
        CLIENT_ID.to_string(),
        agent_signer,
        core.core_pub,
        Duration::from_secs(2),
        None,
    )
    .unwrap();
    let agent = build_agent_router(Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: tmp.path().to_path_buf(),
        core_client,
        auth_cache: AuthCache::new(16, 15),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: true,
    }));

    // Extensionless SPA route -> falls back to /index.html.enc
    let (st1, _, b1) = send_agent(&agent, Method::GET, "/dashboard/users/42", None).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(b1, spa_html);

    // Missing file with extension -> still 404
    let (st2, _, _) = send_agent(&agent, Method::GET, "/missing-bundle.js", None).await;
    assert_eq!(st2, StatusCode::NOT_FOUND);
}
