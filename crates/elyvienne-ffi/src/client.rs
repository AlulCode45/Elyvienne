use crate::config::FfiConfig;
use crate::error::{
    ELYVIENNE_ERR_CLIENT_ID_MISMATCH, ELYVIENNE_ERR_DECRYPTION_FAILED, ELYVIENNE_ERR_INTERNAL,
    ELYVIENNE_ERR_INVALID_CONFIG, ELYVIENNE_ERR_RESOURCE_ID_MISMATCH, map_agent_error,
};
use elyvienne_agent::cache::{AuthCache, CacheKey};
use elyvienne_agent::core_client::{CoreClient, CoreMtlsConfig, spawn_revocation_listener};
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight};
use elyvienne_crypto::{EncHeader, InMemoryDecryptor, SigningKeyPair};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;

pub struct ElyvienneClient {
    runtime: Runtime,
    state: Arc<AgentState>,
    sse_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ElyvienneClient {
    pub(crate) fn from_config_json(cfg_str: &str) -> Result<Self, i32> {
        let cfg =
            serde_json::from_str::<FfiConfig>(cfg_str).map_err(|_| ELYVIENNE_ERR_INVALID_CONFIG)?;

        let signing_key = SigningKeyPair::from_hex(&cfg.agent_signing_key_hex)
            .map_err(|_| ELYVIENNE_ERR_INVALID_CONFIG)?;

        let core_pub_vec = hex::decode(cfg.core_public_key_hex.trim())
            .map_err(|_| ELYVIENNE_ERR_INVALID_CONFIG)?;
        let core_pub_bytes: [u8; 32] = core_pub_vec
            .try_into()
            .map_err(|_| ELYVIENNE_ERR_INVALID_CONFIG)?;

        let ca_buf = cfg.ca_cert_path.as_deref().map(PathBuf::from);
        let id_buf = cfg.client_identity_pem_path.as_deref().map(PathBuf::from);
        let mtls = match (&ca_buf, &id_buf) {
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
        .map_err(|_| ELYVIENNE_ERR_INVALID_CONFIG)?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| ELYVIENNE_ERR_INTERNAL)?;

        let state = Arc::new(AgentState {
            client_id: cfg.client_id,
            storage_root: PathBuf::from(cfg.storage_root.unwrap_or_else(|| ".".to_string())),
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

    pub(crate) fn clear_cache(&self) {
        self.state.auth_cache.clear();
    }

    pub(crate) fn abort_sse(&mut self) {
        if let Some(handle) = self.sse_handle.take() {
            handle.abort();
        }
    }

    pub(crate) fn decrypt_reader<R: Read>(
        &self,
        reader: &mut R,
        expected_resource_id: Option<&str>,
    ) -> Result<Vec<u8>, i32> {
        let (header, raw_header) =
            EncHeader::decode(reader).map_err(|_| ELYVIENNE_ERR_DECRYPTION_FAILED)?;

        if header.client_id != self.state.client_id {
            return Err(ELYVIENNE_ERR_CLIENT_ID_MISMATCH);
        }

        if let Some(expected) = expected_resource_id
            && header.resource_id != expected
        {
            return Err(ELYVIENNE_ERR_RESOURCE_ID_MISMATCH);
        }

        let mut dek_hasher = Sha256::new();
        dek_hasher.update(header.wrapped_dek);
        let wrapped_dek_hash: [u8; 32] = dek_hasher.finalize().into();

        let cache_key = CacheKey {
            client_id: header.client_id.clone(),
            resource_id: header.resource_id.clone(),
            key_version: header.key_version,
            wrapped_dek_hash,
        };

        let state = &self.state;
        let dek = self.runtime.block_on(async {
            if let Some(cached) = state.auth_cache.get(&cache_key) {
                return Ok::<_, i32>(cached.dek);
            }
            let sf_lock = state.inflight.lock_for(&cache_key);
            let _sf_guard = sf_lock.lock().await;
            if let Some(cached) = state.auth_cache.get(&cache_key) {
                return Ok(cached.dek);
            }
            let (dek, auth_id, expires_at) = state
                .core_client
                .authorize_decryption(&header)
                .await
                .map_err(map_agent_error)?;
            state
                .auth_cache
                .insert(cache_key, dek.clone(), auth_id, expires_at);
            Ok(dek)
        })?;

        let decryptor = InMemoryDecryptor::new(header, &raw_header, dek);
        let mut pt_zero = decryptor
            .decrypt_all_from_reader(reader)
            .map_err(|_| ELYVIENNE_ERR_DECRYPTION_FAILED)?;

        // Move plaintext bytes out into an owned Vec (zeroized by elyvienne_buffer_free).
        let out = std::mem::take(&mut *pt_zero);
        Ok(out)
    }
}
