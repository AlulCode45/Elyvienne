use crate::error::VfsError;
use elyvienne_agent::cache::{AuthCache, CacheKey};
use elyvienne_agent::core_client::{CoreClient, CoreMtlsConfig, spawn_revocation_listener};
use elyvienne_agent::error::AgentError;
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight};
use elyvienne_crypto::{DataEncryptionKey, EncHeader, SigningKeyPair};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;

/// Dependency inversion trait for authorizing DEKs in memory.
pub trait DekAuthorizer: Send + Sync {
    fn authorize_dek(&self, header: &EncHeader) -> Result<DataEncryptionKey, VfsError>;
    fn clear_cache(&self);
}

#[derive(Debug, Clone)]
pub struct CoreAuthorizerConfig {
    pub core_url: String,
    pub client_id: String,
    pub agent_signing_key_hex: String,
    pub core_public_key_hex: String,
    pub storage_root: PathBuf,
    pub timeout_ms: u64,
    pub cache_capacity: usize,
    pub cache_ttl_secs: i64,
    pub ca_cert_path: Option<PathBuf>,
    pub client_identity_pem_path: Option<PathBuf>,
    pub enable_sse_revocation: bool,
}

pub struct CoreDekAuthorizer {
    runtime: Runtime,
    state: Arc<AgentState>,
    sse_handle: Option<tokio::task::JoinHandle<()>>,
}

impl CoreDekAuthorizer {
    pub fn new(cfg: CoreAuthorizerConfig) -> anyhow::Result<Self> {
        let signing_key = SigningKeyPair::from_hex(&cfg.agent_signing_key_hex)
            .map_err(|e| anyhow::anyhow!("invalid agent signing key: {e}"))?;

        let core_pub_vec = hex::decode(cfg.core_public_key_hex.trim())
            .map_err(|e| anyhow::anyhow!("invalid core public key hex: {e}"))?;
        let core_pub_bytes: [u8; 32] = core_pub_vec
            .try_into()
            .map_err(|_| anyhow::anyhow!("core public key must be 32 bytes"))?;

        let mtls = match (&cfg.ca_cert_path, &cfg.client_identity_pem_path) {
            (Some(ca), Some(id)) => Some(CoreMtlsConfig {
                ca_cert_path: ca.as_path(),
                client_identity_pem_path: id.as_path(),
            }),
            _ => None,
        };

        let core_client = CoreClient::new(
            cfg.core_url,
            cfg.client_id.clone(),
            signing_key,
            core_pub_bytes,
            Duration::from_millis(cfg.timeout_ms),
            mtls,
        )
        .map_err(|e| anyhow::anyhow!("failed to build CoreClient: {e}"))?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;

        let state = Arc::new(AgentState {
            client_id: cfg.client_id,
            storage_root: cfg.storage_root,
            core_client,
            auth_cache: AuthCache::new(cfg.cache_capacity, cfg.cache_ttl_secs),
            metrics: AgentMetrics::default(),
            inflight: SingleFlight::default(),
            spa_fallback: false,
        });

        let sse_handle = if cfg.enable_sse_revocation {
            let _guard = runtime.enter();
            Some(spawn_revocation_listener(state.clone()))
        } else {
            None
        };

        Ok(Self {
            runtime,
            state,
            sse_handle,
        })
    }
}

impl Drop for CoreDekAuthorizer {
    fn drop(&mut self) {
        if let Some(handle) = self.sse_handle.take() {
            handle.abort();
        }
    }
}

impl DekAuthorizer for CoreDekAuthorizer {
    fn authorize_dek(&self, header: &EncHeader) -> Result<DataEncryptionKey, VfsError> {
        let mut hasher = Sha256::new();
        hasher.update(header.wrapped_dek);
        let wrapped_dek_hash: [u8; 32] = hasher.finalize().into();

        let cache_key = CacheKey {
            client_id: header.client_id.clone(),
            resource_id: header.resource_id.clone(),
            key_version: header.key_version,
            wrapped_dek_hash,
        };

        let state = &self.state;
        self.runtime.block_on(async {
            if let Some(cached) = state.auth_cache.get(&cache_key) {
                return Ok(cached.dek);
            }
            let sf_lock = state.inflight.lock_for(&cache_key);
            let _sf_guard = sf_lock.lock().await;
            if let Some(cached) = state.auth_cache.get(&cache_key) {
                return Ok(cached.dek);
            }
            let (dek, auth_id, expires_at) = state
                .core_client
                .authorize_decryption(header)
                .await
                .map_err(|e| match e {
                AgentError::Forbidden { message, .. } => VfsError::PermissionDenied(message),
                AgentError::ServiceUnavailable(msg) => VfsError::PermissionDenied(msg),
                other => VfsError::PermissionDenied(other.to_string()),
            })?;

            state
                .auth_cache
                .insert(cache_key, dek.clone(), auth_id, expires_at);
            Ok(dek)
        })
    }

    fn clear_cache(&self) {
        self.state.auth_cache.clear();
    }
}
