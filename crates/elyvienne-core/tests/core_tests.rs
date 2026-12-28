use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use elyvienne_common::api::{
    ApiErrorEnvelope, AuthenticateRequest, AuthenticateResponse, ClientStatusResponse,
    CreateClientRequest, CreateClientResponse, DecryptAuthorizeRequest, DecryptAuthorizeResponse,
    KeyExportRequest, KeyExportResponse, KeyRotateRequest, KeyRotateResponse, RevokeClientRequest,
    RevokeClientResponse, UpdateClientCredentialsRequest, UpdateClientStatusRequest,
};
use elyvienne_common::domain::{Algorithm, ClientStatus, KeyStatus};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_core::tls::PeerCertFingerprint;
use elyvienne_crypto::{
    DEFAULT_CHUNK_SIZE, EncHeader, EncryptParams, InMemoryDecryptor, MasterKey, SigningKeyPair,
    TransportEphemeralKeyPair, canonical_authenticate_payload, canonical_authorize_request_payload,
    canonical_authorize_response_payload, encrypt_bytes, verify_signature,
};
use http_body_util::BodyExt;
use std::io::Cursor;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

const ADMIN_TOKEN: &str = "test-admin-secret-token";
const CLIENT_FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct TestHarness {
    app: axum::Router,
    state: Arc<CoreState>,
    core_pub: [u8; 32],
}

async fn setup_harness(require_mtls: bool) -> TestHarness {
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .expect("in-memory sqlite migration");
    let master_key = MasterKey::generate();
    let core_signing_key = SigningKeyPair::generate();
    let core_pub = core_signing_key.public_key_bytes();

    let state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token: Zeroizing::new(ADMIN_TOKEN.to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::default(),
        auth_lease_secs: 30,
        require_mtls,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());

    TestHarness {
        app,
        state,
        core_pub,
    }
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
    admin_bearer: Option<&str>,
    peer_fp: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    if let Some(tok) = admin_bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }

    let payload = match body {
        Some(v) => Body::from(serde_json::to_vec(&v).unwrap()),
        None => Body::empty(),
    };

    let mut req = builder.body(payload).unwrap();
    if let Some(fp) = peer_fp {
        req.extensions_mut()
            .insert(PeerCertFingerprint(Some(fp.to_string())));
    }

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

async fn register_client(
    h: &TestHarness,
    client_id: &str,
    agent_signer: &SigningKeyPair,
) -> CreateClientResponse {
    let req = CreateClientRequest {
        client_id: client_id.to_string(),
        name: "Example Web".to_string(),
        mtls_cert_sha256: CLIENT_FP.to_string(),
        ed25519_public_key: hex::encode(agent_signer.public_key_bytes()),
        expires_at: None,
    };
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients",
        Some(serde_json::to_value(req).unwrap()),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    serde_json::from_slice(&bytes).unwrap()
}

fn build_auth_request(
    client_id: &str,
    signer: &SigningKeyPair,
    ts_offset: i64,
) -> AuthenticateRequest {
    let request_id = Uuid::now_v7().to_string();
    let timestamp = Utc::now().timestamp() + ts_offset;
    let payload = canonical_authenticate_payload(client_id, &request_id, timestamp);
    let sig = signer.sign(&payload);
    AuthenticateRequest {
        client_id: client_id.to_string(),
        request_id,
        timestamp,
        signature: B64.encode(sig),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_authorize_request(
    client_id: &str,
    resource_id: &str,
    key_version: u32,
    wrapped_dek: &[u8; 40],
    eph: &TransportEphemeralKeyPair,
    signer: &SigningKeyPair,
    request_id: String,
    ts_offset: i64,
) -> DecryptAuthorizeRequest {
    let timestamp = Utc::now().timestamp() + ts_offset;
    let wrapped_dek_b64 = B64.encode(wrapped_dek);
    let agent_eph_b64 = B64.encode(eph.public_key_bytes());
    let payload = canonical_authorize_request_payload(
        client_id,
        resource_id,
        key_version,
        &wrapped_dek_b64,
        &agent_eph_b64,
        &request_id,
        timestamp,
    );
    let sig = signer.sign(&payload);
    DecryptAuthorizeRequest {
        client_id: client_id.to_string(),
        resource_id: resource_id.to_string(),
        key_version,
        wrapped_dek: wrapped_dek_b64,
        agent_ephemeral_pubkey: agent_eph_b64,
        request_id,
        timestamp,
        signature: B64.encode(sig),
    }
}

#[tokio::test]
async fn end_to_end_register_authorize_and_decrypt_in_memory() {
    let h = setup_harness(true).await;
    let agent_signer = SigningKeyPair::generate();
    let created = register_client(&h, "client_123", &agent_signer).await;
    assert_eq!(created.status, ClientStatus::Active);
    assert_eq!(created.active_key_version, 1);

    // Simulate client encrypting a resource with their KEK v1
    let key_rec = h.state.repo.get_client_key("client_123", 1).await.unwrap();
    let kek = h.state.master_key.unwrap_kek(&key_rec.wrapped_kek).unwrap();
    let plaintext = b"<!doctype html><html><body>Hello Elyvienne Core!</body></html>";
    let (enc_header, encrypted_bytes) = encrypt_bytes(
        plaintext,
        &kek,
        &EncryptParams {
            client_id: "client_123".to_string(),
            resource_id: "/index.html".to_string(),
            content_type: "text/html".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();

    // 1. Agent authenticates
    let auth_req = build_auth_request("client_123", &agent_signer, 0);
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(auth_req).unwrap()),
        None,
        Some(CLIENT_FP),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_resp: AuthenticateResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(auth_resp.authenticated);
    assert_eq!(auth_resp.active_key_version, 1);

    // 2. Agent requests decryption authorization
    let eph = TransportEphemeralKeyPair::generate();
    let req_id = Uuid::now_v7().to_string();
    let dec_req = build_authorize_request(
        "client_123",
        &enc_header.resource_id,
        enc_header.key_version,
        &enc_header.wrapped_dek,
        &eph,
        &agent_signer,
        req_id.clone(),
        0,
    );

    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/decrypt/authorize",
        Some(serde_json::to_value(dec_req).unwrap()),
        None,
        Some(CLIENT_FP),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dec_resp: DecryptAuthorizeResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(dec_resp.authorized);

    // 3. Verify Core Ed25519 signature on response
    let resp_payload = canonical_authorize_response_payload(
        &dec_resp.authorization_id,
        "client_123",
        &enc_header.resource_id,
        enc_header.key_version,
        &req_id,
        &dec_resp.expires_at,
        &dec_resp.core_ephemeral_pubkey,
        &dec_resp.transport_wrapped_dek,
    );
    let core_sig: [u8; 64] = B64
        .decode(&dec_resp.core_signature)
        .unwrap()
        .try_into()
        .unwrap();
    verify_signature(&h.core_pub, &resp_payload, &core_sig).unwrap();

    // 4. Unwrap ephemeral DEK and decrypt .enc in memory
    let core_eph_pub: [u8; 32] = B64
        .decode(&dec_resp.core_ephemeral_pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    let transport_wrapped: [u8; 40] = B64
        .decode(&dec_resp.transport_wrapped_dek)
        .unwrap()
        .try_into()
        .unwrap();
    let dek = eph
        .unwrap_dek(
            &core_eph_pub,
            &transport_wrapped,
            "client_123",
            &enc_header.resource_id,
            &req_id,
        )
        .unwrap();

    let mut cursor = Cursor::new(&encrypted_bytes);
    let (decoded_hdr, raw_hdr) = EncHeader::decode(&mut cursor).unwrap();
    let decryptor = InMemoryDecryptor::new(decoded_hdr, &raw_hdr, dek);
    let recovered = decryptor.decrypt_all_from_reader(&mut cursor).unwrap();
    assert_eq!(recovered.as_slice(), plaintext);
}

#[tokio::test]
async fn status_suspension_and_permanent_revocation_enforced() {
    let h = setup_harness(false).await;
    let agent_signer = SigningKeyPair::generate();
    register_client(&h, "client_s", &agent_signer).await;

    // Suspend client
    let (status, bytes) = send_json(
        &h.app,
        "PATCH",
        "/api/v1/clients/client_s/status",
        Some(
            serde_json::to_value(UpdateClientStatusRequest {
                status: ClientStatus::Suspended,
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let st: ClientStatusResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(st.status, ClientStatus::Suspended);

    // Authenticate fails with 403 CLIENT_SUSPENDED
    let auth_req = build_auth_request("client_s", &agent_signer, 0);
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(auth_req).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "CLIENT_SUSPENDED");

    // Reactivate client -> 200
    let (status, _) = send_json(
        &h.app,
        "PATCH",
        "/api/v1/clients/client_s/status",
        Some(
            serde_json::to_value(UpdateClientStatusRequest {
                status: ClientStatus::Active,
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let auth_req2 = build_auth_request("client_s", &agent_signer, 0);
    let (status, _) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(auth_req2).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Revoke client permanently
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients/client_s/revoke",
        Some(
            serde_json::to_value(RevokeClientRequest {
                reason: "compromised".to_string(),
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rev: RevokeClientResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rev.status, ClientStatus::Revoked);

    // Cannot reactivate revoked client
    let (status, _) = send_json(
        &h.app,
        "PATCH",
        "/api/v1/clients/client_s/status",
        Some(
            serde_json::to_value(UpdateClientStatusRequest {
                status: ClientStatus::Active,
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn key_rotation_normal_and_emergency() {
    let h = setup_harness(false).await;
    let agent_signer = SigningKeyPair::generate();
    register_client(&h, "client_rot", &agent_signer).await;

    // Encrypt v1 asset
    let k1 = h.state.repo.get_client_key("client_rot", 1).await.unwrap();
    let kek1 = h.state.master_key.unwrap_kek(&k1.wrapped_kek).unwrap();
    let (hdr1, _) = encrypt_bytes(
        b"v1",
        &kek1,
        &EncryptParams {
            client_id: "client_rot".to_string(),
            resource_id: "/v1.html".to_string(),
            content_type: "text/html".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();

    // Normal rotation v1 -> DECRYPT_ONLY, v2 -> ACTIVE
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients/client_rot/keys/rotate",
        Some(serde_json::to_value(KeyRotateRequest { emergency: false }).unwrap()),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rot1: KeyRotateResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rot1.previous_key_version, 1);
    assert_eq!(rot1.new_key_version, 2);
    assert_eq!(rot1.previous_key_status, KeyStatus::DecryptOnly);

    // v1 still authorized for decryption
    let eph1 = TransportEphemeralKeyPair::generate();
    let req1 = build_authorize_request(
        "client_rot",
        "/v1.html",
        1,
        &hdr1.wrapped_dek,
        &eph1,
        &agent_signer,
        Uuid::now_v7().to_string(),
        0,
    );
    let (status, _) = send_json(
        &h.app,
        "POST",
        "/api/v1/decrypt/authorize",
        Some(serde_json::to_value(req1).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Encrypt v2 asset
    let k2 = h.state.repo.get_client_key("client_rot", 2).await.unwrap();
    let kek2 = h.state.master_key.unwrap_kek(&k2.wrapped_kek).unwrap();
    let (hdr2, _) = encrypt_bytes(
        b"v2",
        &kek2,
        &EncryptParams {
            client_id: "client_rot".to_string(),
            resource_id: "/v2.html".to_string(),
            content_type: "text/html".to_string(),
            key_version: 2,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();

    // Emergency rotation v2 -> REVOKED, v3 -> ACTIVE
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients/client_rot/keys/rotate",
        Some(serde_json::to_value(KeyRotateRequest { emergency: true }).unwrap()),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rot2: KeyRotateResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rot2.previous_key_status, KeyStatus::Revoked);

    // v2 must now be rejected with 403 KEY_REVOKED
    let eph2 = TransportEphemeralKeyPair::generate();
    let req2 = build_authorize_request(
        "client_rot",
        "/v2.html",
        2,
        &hdr2.wrapped_dek,
        &eph2,
        &agent_signer,
        Uuid::now_v7().to_string(),
        0,
    );
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/decrypt/authorize",
        Some(serde_json::to_value(req2).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "KEY_REVOKED");
}

#[tokio::test]
async fn replay_signature_mtls_and_admin_auth_checks() {
    let h = setup_harness(true).await;
    let agent_signer = SigningKeyPair::generate();
    register_client(&h, "client_sec", &agent_signer).await;

    // 1. Unauthorized admin token
    let (status, _) = send_json(
        &h.app,
        "GET",
        "/api/v1/clients/client_sec/status",
        None,
        Some("wrong-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Wrong mTLS cert fingerprint
    let auth_req = build_auth_request("client_sec", &agent_signer, 0);
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(&auth_req).unwrap()),
        None,
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "MTLS_IDENTITY_MISMATCH");

    // 3. Replay attack (reuse same request_id)
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(&auth_req).unwrap()),
        None,
        Some(CLIENT_FP),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "REPLAY_DETECTED");

    // 4. Stale timestamp
    let stale_req = build_auth_request("client_sec", &agent_signer, -120);
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(stale_req).unwrap()),
        None,
        Some(CLIENT_FP),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "TIMESTAMP_OUT_OF_WINDOW");

    // 5. Bad Ed25519 signature
    let mut bad_sig_req = build_auth_request("client_sec", &agent_signer, 0);
    bad_sig_req.signature = B64.encode([0u8; 64]);
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(bad_sig_req).unwrap()),
        None,
        Some(CLIENT_FP),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err.error.code, "AUTHENTICATION_FAILED");

    // 6. Audit logs recorded without secret key material
    let logs = h.state.repo.list_audit_logs(20).await.unwrap();
    assert!(!logs.is_empty());
    for log in &logs {
        assert!(!log.detail_json.contains("wrapped_kek"));
        assert!(!log.detail_json.contains("wrapped_dek"));
    }
}

#[tokio::test]
async fn admin_key_export_endpoint_test() {
    let h = setup_harness(false).await;
    let agent_signer = SigningKeyPair::generate();
    register_client(&h, "client_exp", &agent_signer).await;

    // Missing/wrong admin token -> 401
    let (status, _) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients/client_exp/keys/export",
        Some(serde_json::to_value(KeyExportRequest { key_version: None }).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid admin token -> returns KEK hex for active version 1
    let (status, bytes) = send_json(
        &h.app,
        "POST",
        "/api/v1/clients/client_exp/keys/export",
        Some(serde_json::to_value(KeyExportRequest { key_version: None }).unwrap()),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resp: KeyExportResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp.client_id, "client_exp");
    assert_eq!(resp.key_version, 1);
    assert_eq!(resp.kek_hex.len(), 64);
}

#[tokio::test]
async fn replay_cache_capacity_and_rate_limiter_tests() {
    // 1. ReplayCache capacity saturation -> 429 REPLAY_CACHE_SATURATED
    let cache = ReplayCache::with_capacity(30, 60, 2);
    let now = Utc::now().timestamp();
    assert!(cache.validate_and_record("r1", now).is_ok());
    assert!(cache.validate_and_record("r2", now).is_ok());
    let err = cache.validate_and_record("r3", now).unwrap_err();
    assert!(err.to_string().contains("REPLAY_CACHE_SATURATED"));

    // 2. RateLimiter per-client -> 429 TOO_MANY_REQUESTS on /api/v1/agent/authenticate
    let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let state = Arc::new(CoreState {
        repo,
        master_key: MasterKey::generate(),
        core_signing_key: SigningKeyPair::generate(),
        admin_token: Zeroizing::new(ADMIN_TOKEN.to_string()),
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::new(2, 60),
        auth_lease_secs: 30,
        require_mtls: false,
        metrics: CoreMetrics::default(),
        revocation_tx: CoreState::new_revocation_channel(),
    });
    let app = build_router(state.clone());
    let h = TestHarness {
        app,
        state,
        core_pub: [0u8; 32],
    };
    let agent_signer = SigningKeyPair::generate();
    register_client(&h, "client_rl", &agent_signer).await;

    for i in 0..2 {
        let req = build_auth_request("client_rl", &agent_signer, 0);
        let (st, _) = send_json(
            &h.app,
            "POST",
            "/api/v1/agent/authenticate",
            Some(serde_json::to_value(req).unwrap()),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "req {i} should succeed");
    }

    let req3 = build_auth_request("client_rl", &agent_signer, 0);
    let (st3, bytes3) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(req3).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(st3, StatusCode::TOO_MANY_REQUESTS);
    let err: ApiErrorEnvelope = serde_json::from_slice(&bytes3).unwrap();
    assert_eq!(err.error.code, "RATE_LIMIT_EXCEEDED");
}

#[tokio::test]
async fn client_credential_rotation_test() {
    let h = setup_harness(false).await;
    let old_signer = SigningKeyPair::generate();
    register_client(&h, "client_cred", &old_signer).await;

    let new_signer = SigningKeyPair::generate();
    let new_fp = "9999999999999999999999999999999999999999999999999999999999999999";

    let (status, _) = send_json(
        &h.app,
        "PATCH",
        "/api/v1/clients/client_cred/credentials",
        Some(
            serde_json::to_value(UpdateClientCredentialsRequest {
                mtls_cert_sha256: Some(new_fp.to_string()),
                ed25519_public_key: Some(hex::encode(new_signer.public_key_bytes())),
                expires_at: None,
                clear_expires_at: false,
            })
            .unwrap(),
        ),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Old signer must be rejected
    let old_req = build_auth_request("client_cred", &old_signer, 0);
    let (st_old, _) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(old_req).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(st_old, StatusCode::UNAUTHORIZED);

    // New signer must succeed
    let new_req = build_auth_request("client_cred", &new_signer, 0);
    let (st_new, _) = send_json(
        &h.app,
        "POST",
        "/api/v1/agent/authenticate",
        Some(serde_json::to_value(new_req).unwrap()),
        None,
        None,
    )
    .await;
    assert_eq!(st_new, StatusCode::OK);
}
