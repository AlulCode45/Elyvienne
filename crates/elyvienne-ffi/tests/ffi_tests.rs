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
use elyvienne_ffi::{
    ELYVIENNE_ERR_AUTHORIZATION_DENIED, ELYVIENNE_ERR_NULL_POINTER,
    ELYVIENNE_ERR_RESOURCE_ID_MISMATCH, ELYVIENNE_OK, ElyvienneBuffer, ElyvienneClient,
    elyvienne_buffer_free, elyvienne_client_free, elyvienne_client_new, elyvienne_decrypt_bytes,
    elyvienne_decrypt_file, elyvienne_version,
};
use std::ffi::{CStr, CString};
use std::fs;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[test]
fn ffi_version_and_null_pointer_guards() {
    let ver_ptr = elyvienne_version();
    assert!(!ver_ptr.is_null());
    let ver = unsafe { CStr::from_ptr(ver_ptr) }.to_str().unwrap();
    assert!(!ver.is_empty());

    let mut client: *mut ElyvienneClient = ptr::null_mut();
    assert_eq!(
        unsafe { elyvienne_client_new(ptr::null(), &mut client) },
        ELYVIENNE_ERR_NULL_POINTER
    );

    let mut buf = ElyvienneBuffer {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(
        unsafe { elyvienne_decrypt_file(ptr::null(), ptr::null(), ptr::null(), &mut buf) },
        ELYVIENNE_ERR_NULL_POINTER
    );
}

#[test]
fn ffi_end_to_end_decrypt_anti_swap_and_sse_revocation() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_id = "client_ffi_e2e";
    let fp = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let (core_addr, core_state, core_pub, agent_signer, core_handle) = rt.block_on(async {
        let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap();
        let master_key = MasterKey::generate();
        let core_signing_key = SigningKeyPair::generate();
        let core_pub = core_signing_key.public_key_bytes();
        let agent_signer = SigningKeyPair::generate();

        repo.create_client(
            client_id,
            "FFI Test Client",
            fp,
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
            admin_token: Zeroizing::new("ffi-admin".to_string()),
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
    });

    let tmp = TempDir::new().unwrap();
    let enc_path = tmp.path().join("app.py.enc");
    let plaintext = b"print('Hello from Elyvienne FFI')\n";

    let enc_bytes = rt.block_on(async {
        let key_rec = core_state.repo.get_client_key(client_id, 1).await.unwrap();
        let kek = core_state
            .master_key
            .unwrap_kek(&key_rec.wrapped_kek)
            .unwrap();
        let (_hdr, bytes) = encrypt_bytes(
            plaintext,
            &kek,
            &EncryptParams {
                client_id: client_id.to_string(),
                resource_id: "/app.py".to_string(),
                content_type: "text/x-python".to_string(),
                key_version: 1,
                algorithm: Algorithm::Aes256Gcm,
                chunk_size: DEFAULT_CHUNK_SIZE,
            },
        )
        .unwrap();
        bytes
    });
    fs::write(&enc_path, &enc_bytes).unwrap();

    let cfg_json = serde_json::json!({
        "core_url": format!("http://{core_addr}"),
        "client_id": client_id,
        "agent_signing_key_hex": hex::encode(*agent_signer.secret_bytes()),
        "core_public_key_hex": hex::encode(core_pub),
        "cache_ttl_secs": 60,
        "enable_sse_revocation": true
    })
    .to_string();
    let cfg_c = CString::new(cfg_json).unwrap();
    let mut ffi_client: *mut ElyvienneClient = ptr::null_mut();

    assert_eq!(
        unsafe { elyvienne_client_new(cfg_c.as_ptr(), &mut ffi_client) },
        ELYVIENNE_OK
    );
    assert!(!ffi_client.is_null());

    // Give background SSE listener time to subscribe
    std::thread::sleep(Duration::from_millis(120));

    // 1. Decrypt file
    let path_c = CString::new(enc_path.to_str().unwrap()).unwrap();
    let res_c = CString::new("/app.py").unwrap();
    let mut out = ElyvienneBuffer {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(
        unsafe { elyvienne_decrypt_file(ffi_client, path_c.as_ptr(), res_c.as_ptr(), &mut out) },
        ELYVIENNE_OK
    );
    let recovered = unsafe { std::slice::from_raw_parts(out.data, out.len) };
    assert_eq!(recovered, plaintext);
    unsafe { elyvienne_buffer_free(out) };

    // 2. Decrypt raw bytes
    let mut out2 = ElyvienneBuffer {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(
        unsafe {
            elyvienne_decrypt_bytes(
                ffi_client,
                enc_bytes.as_ptr(),
                enc_bytes.len(),
                res_c.as_ptr(),
                &mut out2,
            )
        },
        ELYVIENNE_OK
    );
    let recovered2 = unsafe { std::slice::from_raw_parts(out2.data, out2.len) };
    assert_eq!(recovered2, plaintext);
    unsafe { elyvienne_buffer_free(out2) };

    // 3. Anti file-swap check
    let wrong_res_c = CString::new("/wrong.py").unwrap();
    let mut out_wrong = ElyvienneBuffer {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(
        unsafe {
            elyvienne_decrypt_file(
                ffi_client,
                path_c.as_ptr(),
                wrong_res_c.as_ptr(),
                &mut out_wrong,
            )
        },
        ELYVIENNE_ERR_RESOURCE_ID_MISMATCH
    );

    // 4. Suspend client on Core + broadcast SSE revocation -> FFI client must fail closed
    rt.block_on(async {
        core_state
            .repo
            .update_client_status(client_id, ClientStatus::Suspended)
            .await
            .unwrap();
        let _ = core_state.revocation_tx.send(RevocationEvent {
            client_id: client_id.to_string(),
            reason: "CLIENT_SUSPENDED".to_string(),
            key_version: None,
        });
    });
    std::thread::sleep(Duration::from_millis(150));

    let mut out_revoked = ElyvienneBuffer {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(
        unsafe {
            elyvienne_decrypt_file(
                ffi_client,
                path_c.as_ptr(),
                res_c.as_ptr(),
                &mut out_revoked,
            )
        },
        ELYVIENNE_ERR_AUTHORIZATION_DENIED
    );

    unsafe { elyvienne_client_free(ffi_client) };
    core_handle.abort();
}
