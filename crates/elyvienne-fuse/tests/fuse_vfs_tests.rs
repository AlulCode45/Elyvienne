use elyvienne_common::api::RevocationEvent;
use elyvienne_common::domain::{Algorithm, ClientStatus};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::RateLimiter;
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::routes::build_router;
use elyvienne_core::state::CoreState;
use elyvienne_crypto::{
    DEFAULT_CHUNK_SIZE, DataEncryptionKey, EncHeader, EncryptParams, MasterKey, SigningKeyPair,
    encrypt_bytes,
};
use elyvienne_fuse::authorizer::{CoreAuthorizerConfig, CoreDekAuthorizer, DekAuthorizer};
use elyvienne_fuse::error::VfsError;
use elyvienne_fuse::inode::{InodeKind, InodeTree, ROOT_INO};
use elyvienne_fuse::vfs::VirtualFs;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RejectAllAuthorizer;

impl DekAuthorizer for RejectAllAuthorizer {
    fn authorize_dek(&self, _header: &EncHeader) -> Result<DataEncryptionKey, VfsError> {
        Err(VfsError::PermissionDenied("denied".to_string()))
    }

    fn clear_cache(&self) {}
}

#[test]
fn vfs_inode_tree_strips_enc_and_enforces_anti_swap() {
    let tmp = TempDirGuard::new("elyvienne_fuse_tree");
    let root = tmp.path();
    fs::create_dir_all(root.join("config")).unwrap();
    fs::create_dir_all(root.join("big")).unwrap();

    let master = MasterKey::generate();
    let kek = elyvienne_crypto::ClientKek::generate();
    let _wrapped_kek = master.wrap_kek(&kek).unwrap();

    let config_pt = br#"{"secret":"ok"}"#;
    let (_, config_enc) = encrypt_bytes(
        config_pt,
        &kek,
        &EncryptParams {
            client_id: "fuse_client".to_string(),
            resource_id: "/config/app.json".to_string(),
            content_type: "application/json".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();
    fs::write(root.join("config/app.json.enc"), config_enc).unwrap();

    // Swapped file: lives at /config/swapped.json.enc but claims /other/path.json
    let (_, swapped_enc) = encrypt_bytes(
        b"swapped",
        &kek,
        &EncryptParams {
            client_id: "fuse_client".to_string(),
            resource_id: "/other/path.json".to_string(),
            content_type: "application/json".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();
    fs::write(root.join("config/swapped.json.enc"), swapped_enc).unwrap();

    let tree = InodeTree::scan(root, "fuse_client").unwrap();
    assert_eq!(tree.file_count(), 1);

    let vfs = VirtualFs::new(tree, RejectAllAuthorizer);
    let config_dir = vfs.lookup(ROOT_INO, "config").unwrap();
    assert_eq!(config_dir.kind, InodeKind::Directory);

    let app_json = vfs.lookup(config_dir.ino, "app.json").unwrap();
    assert_eq!(app_json.kind, InodeKind::File);
    assert_eq!(app_json.size, config_pt.len() as u64);

    // Swapped file must be excluded from virtual tree
    let swapped_err = vfs.lookup(config_dir.ino, "swapped.json").unwrap_err();
    assert_eq!(swapped_err.to_errno(), 2); // ENOENT

    // Reading a directory returns EISDIR
    let dir_read_err = vfs.read(config_dir.ino, 0, 16).unwrap_err();
    assert_eq!(dir_read_err.to_errno(), 21); // EISDIR

    // Read-only error returns EROFS
    assert_eq!(vfs.write_denied().to_errno(), 30);
}

#[test]
fn vfs_range_decryption_and_sse_revocation_fail_closed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client_id = "client_fuse_e2e";
    let fp = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let (core_addr, core_state, core_pub, agent_signer, kek, core_handle) = rt.block_on(async {
        let repo = CoreRepository::connect_and_migrate("sqlite::memory:")
            .await
            .unwrap();
        let master_key = MasterKey::generate();
        let core_signing_key = SigningKeyPair::generate();
        let core_pub = core_signing_key.public_key_bytes();
        let agent_signer = SigningKeyPair::generate();

        repo.create_client(
            client_id,
            "FUSE Test Client",
            fp,
            &hex::encode(agent_signer.public_key_bytes()),
            None,
            &master_key,
        )
        .await
        .unwrap();

        let key_rec = repo.get_client_key(client_id, 1).await.unwrap();
        let kek = master_key.unwrap_kek(&key_rec.wrapped_kek).unwrap();

        let state = Arc::new(CoreState {
            repo,
            master_key,
            core_signing_key,
            admin_token: Zeroizing::new("fuse-admin".to_string()),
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
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        (addr, state, core_pub, agent_signer, kek, handle)
    });

    let tmp = TempDirGuard::new("elyvienne_fuse_e2e");
    let root = tmp.path();
    fs::create_dir_all(root.join("big")).unwrap();

    // 150 KB payload spanning 3 chunks (64 KB default chunk size)
    let blob_pt: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
    let (_, blob_enc) = encrypt_bytes(
        &blob_pt,
        &kek,
        &EncryptParams {
            client_id: client_id.to_string(),
            resource_id: "/big/blob.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            key_version: 1,
            algorithm: Algorithm::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
        },
    )
    .unwrap();
    fs::write(root.join("big/blob.bin.enc"), blob_enc).unwrap();

    let tree = InodeTree::scan(root, client_id).unwrap();
    let authorizer = CoreDekAuthorizer::new(CoreAuthorizerConfig {
        core_url: format!("http://{core_addr}"),
        client_id: client_id.to_string(),
        agent_signing_key_hex: hex::encode(*agent_signer.secret_bytes()),
        core_public_key_hex: hex::encode(core_pub),
        storage_root: root.to_path_buf(),
        timeout_ms: 5_000,
        cache_capacity: 64,
        cache_ttl_secs: 60,
        ca_cert_path: None,
        client_identity_pem_path: None,
        enable_sse_revocation: true,
    })
    .unwrap();

    let vfs = VirtualFs::new(tree, authorizer);
    std::thread::sleep(Duration::from_millis(120));

    let big_dir = vfs.lookup(ROOT_INO, "big").unwrap();
    let blob_attr = vfs.lookup(big_dir.ino, "blob.bin").unwrap();
    assert_eq!(blob_attr.size, 150_000);

    // Cross-chunk range read: offset 65_000 (chunk 0 -> chunk 1 boundary at 65_536), size 2_000
    let slice = vfs.read(blob_attr.ino, 65_000, 2_000).unwrap();
    assert_eq!(slice.as_slice(), &blob_pt[65_000..67_000]);

    // Past-EOF read returns empty Vec
    let eof_slice = vfs.read(blob_attr.ino, 150_000, 64).unwrap();
    assert!(eof_slice.is_empty());

    // Suspend client + emit SSE revocation -> cache cleared -> next read fails closed with EACCES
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
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let err = vfs.read(blob_attr.ino, 0, 128).unwrap_err();
    assert!(matches!(err, VfsError::PermissionDenied(_)));
    assert_eq!(err.to_errno(), 13); // EACCES

    core_handle.abort();
}
