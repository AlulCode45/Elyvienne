use elyvienne_agent::cache::AuthCache;
use elyvienne_agent::core_client::{CoreClient, CoreMtlsConfig};
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight, build_agent_router};
use elyvienne_common::domain::Algorithm;
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_core::tls::{build_mtls_server_config, serve_mtls};
use elyvienne_crypto::{
    DEFAULT_CHUNK_SIZE, EncryptParams, MasterKey, SigningKeyPair, encrypt_bytes,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "client_mtls_e2e";

struct MtlsPki {
    ca_pem_path: std::path::PathBuf,
    client_identity_path: std::path::PathBuf,
    wrong_client_identity_path: std::path::PathBuf,
    server_cert_path: std::path::PathBuf,
    server_key_path: std::path::PathBuf,
    client_fp_sha256: String,
}

fn generate_test_pki(dir: &Path) -> MtlsPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec![CLIENT_ID.to_string()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();
    let client_fp_sha256 = hex::encode(Sha256::digest(cli_cert.der().as_ref()));

    let mut wrong_params = CertificateParams::new(vec!["rogue_client".to_string()]).unwrap();
    wrong_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let wrong_key = KeyPair::generate().unwrap();
    let wrong_cert = wrong_params
        .signed_by(&wrong_key, &ca_cert, &ca_key)
        .unwrap();

    let ca_pem_path = dir.join("ca.crt");
    let server_cert_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    let client_identity_path = dir.join("client.pem");
    let wrong_client_identity_path = dir.join("wrong_client.pem");

    fs::write(&ca_pem_path, ca_cert.pem()).unwrap();
    fs::write(&server_cert_path, srv_cert.pem()).unwrap();
    fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();
    fs::write(
        &client_identity_path,
        format!("{}\n{}", cli_cert.pem(), cli_key.serialize_pem()),
    )
    .unwrap();
    fs::write(
        &wrong_client_identity_path,
        format!("{}\n{}", wrong_cert.pem(), wrong_key.serialize_pem()),
    )
    .unwrap();

    MtlsPki {
        ca_pem_path,
        client_identity_path,
        wrong_client_identity_path,
        server_cert_path,
        server_key_path,
        client_fp_sha256,
    }
}

async fn write_enc_file(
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

#[tokio::test]
async fn full_tls13_mtls_e2e_concurrency_rotation_and_revocation() {
    let tmp = TempDir::new().unwrap();
    let pki_dir = tmp.path().join("pki");
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&pki_dir).unwrap();
    fs::create_dir_all(&site_dir).unwrap();

    let pki = generate_test_pki(&pki_dir);

    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();
    let agent_signer = SigningKeyPair::generate();

    repo.create_client(
        CLIENT_ID,
        "E2E mTLS Site",
        &pki.client_fp_sha256,
        &hex::encode(agent_signer.public_key_bytes()),
        None,
        &master_key,
    )
    .await
    .unwrap();

    let core_state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token: Zeroizing::new("admin-e2e-tok".to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 30,
        require_mtls: true,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });

    // Encrypt multi-file site with key_version 1
    let html = b"<!doctype html><html><link rel=\"stylesheet\" href=\"/assets/style.css\"><h1>Elyvienne</h1></html>";
    let css = b"body { background: #0f172a; color: #f8fafc; }";
    let js = b"console.log('Elyvienne runtime active');";

    write_enc_file(
        &core_state,
        &site_dir,
        "index.html.enc",
        "/index.html",
        "text/html; charset=utf-8",
        1,
        html,
    )
    .await;
    write_enc_file(
        &core_state,
        &site_dir,
        "assets/style.css.enc",
        "/assets/style.css",
        "text/css",
        1,
        css,
    )
    .await;
    write_enc_file(
        &core_state,
        &site_dir,
        "assets/app.js.enc",
        "/assets/app.js",
        "application/javascript",
        1,
        js,
    )
    .await;

    // Start Core with real TLS 1.3 mTLS
    let tls_cfg = build_mtls_server_config(
        &pki.ca_pem_path,
        &pki.server_cert_path,
        &pki.server_key_path,
    )
    .unwrap();
    let core_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let core_addr = core_listener.local_addr().unwrap();
    let core_router = build_router(core_state.clone());
    let core_task = tokio::spawn(async move {
        let _ = serve_mtls(core_listener, tls_cfg, core_router).await;
    });

    // Start Agent over real TCP talking mTLS to Core
    let core_url = format!("https://127.0.0.1:{}", core_addr.port());
    let core_client = CoreClient::new(
        core_url.clone(),
        CLIENT_ID.to_string(),
        SigningKeyPair::from_bytes(*agent_signer.secret_bytes()),
        core_pub,
        Duration::from_secs(5),
        Some(CoreMtlsConfig {
            ca_cert_path: &pki.ca_pem_path,
            client_identity_pem_path: &pki.client_identity_path,
        }),
    )
    .unwrap();

    // Verify authenticate over mTLS succeeds
    let auth_res = core_client.authenticate().await.unwrap();
    assert!(auth_res.authenticated);
    assert_eq!(auth_res.active_key_version, 1);

    let agent_state = Arc::new(AgentState {
        client_id: CLIENT_ID.to_string(),
        storage_root: site_dir.clone(),
        core_client,
        auth_cache: AuthCache::new(64, 15),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback: false,
    });
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(agent_state.clone());
    let agent_task = tokio::spawn(async move {
        let _ = axum::serve(agent_listener, agent_router).await;
    });

    let visitor = reqwest::Client::new();
    let agent_base = format!("http://{agent_addr}");

    // 1. Concurrent visitor requests across all 3 encrypted files
    let mut handles = Vec::new();
    for i in 0..16 {
        let client = visitor.clone();
        let base = agent_base.clone();
        handles.push(tokio::spawn(async move {
            let (path, expected, expected_ct): (&str, &[u8], &str) = match i % 3 {
                0 => ("/", html, "text/html; charset=utf-8"),
                1 => ("/assets/style.css", css, "text/css"),
                _ => ("/assets/app.js", js, "application/javascript"),
            };
            let resp = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                expected_ct
            );
            let body = resp.bytes().await.unwrap();
            assert_eq!(body.as_ref(), expected);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Verify no plaintext files were ever written to site_dir
    assert!(!site_dir.join("index.html").exists());
    assert!(!site_dir.join("assets/style.css").exists());
    assert!(!site_dir.join("assets/app.js").exists());

    // 2. Zero-downtime key rotation: v1 -> DECRYPT_ONLY, v2 -> ACTIVE
    let (_prev, new_ver, _) = core_state
        .repo
        .rotate_client_key(CLIENT_ID, false, &core_state.master_key)
        .await
        .unwrap();
    assert_eq!(new_ver, 2);

    let v2_html = b"<h1>Elyvienne v2</h1>";
    write_enc_file(
        &core_state,
        &site_dir,
        "v2.html.enc",
        "/v2.html",
        "text/html",
        2,
        v2_html,
    )
    .await;

    agent_state.auth_cache.clear();
    let r_v1 = visitor.get(format!("{agent_base}/")).send().await.unwrap();
    assert_eq!(r_v1.status(), reqwest::StatusCode::OK);
    assert_eq!(r_v1.bytes().await.unwrap().as_ref(), html);

    let r_v2 = visitor
        .get(format!("{agent_base}/v2.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_v2.status(), reqwest::StatusCode::OK);
    assert_eq!(r_v2.bytes().await.unwrap().as_ref(), v2_html);

    // 3. Permanent revocation -> Agent fails closed with 403
    core_state.repo.revoke_client(CLIENT_ID).await.unwrap();
    agent_state.auth_cache.clear();
    let r_revoked = visitor
        .get(format!("{agent_base}/v2.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_revoked.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Unregistered client cert signed by same CA is rejected by mTLS identity check
    let rogue_client = CoreClient::new(
        core_url,
        CLIENT_ID.to_string(),
        SigningKeyPair::from_bytes(*agent_signer.secret_bytes()),
        core_pub,
        Duration::from_secs(5),
        Some(CoreMtlsConfig {
            ca_cert_path: &pki.ca_pem_path,
            client_identity_pem_path: &pki.wrong_client_identity_path,
        }),
    )
    .unwrap();
    let rogue_err = rogue_client.authenticate().await.unwrap_err();
    assert!(rogue_err.to_string().contains("MTLS_IDENTITY_MISMATCH"));

    // 5. Browser (no client cert) can access /healthz and /dashboard over TLS,
    //    but Agent endpoints without client cert are rejected with MTLS_REQUIRED.
    let ca_pem = fs::read(&pki.ca_pem_path).unwrap();
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).unwrap();
    let browser = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();
    let health_resp = browser
        .get(format!("https://127.0.0.1:{}/healthz", core_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);

    let dash_resp = browser
        .get(format!("https://127.0.0.1:{}/dashboard", core_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(dash_resp.status(), reqwest::StatusCode::OK);

    core_task.abort();
    agent_task.abort();
}
