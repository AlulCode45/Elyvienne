use elyvienne_agent::cache::{AuthCache, CacheKey};
use elyvienne_agent::core_client::{CoreClient, CoreMtlsConfig, spawn_revocation_listener};
use elyvienne_agent::error::AgentError;
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight};
use elyvienne_crypto::{EncHeader, InMemoryDecryptor, SigningKeyPair};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::{CStr, c_char};
use std::fs::File;
use std::io::{BufReader, Cursor, Read};
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use zeroize::Zeroize;

pub const ELYVIENNE_OK: i32 = 0;
pub const ELYVIENNE_ERR_NULL_POINTER: i32 = -1;
pub const ELYVIENNE_ERR_INVALID_UTF8: i32 = -2;
pub const ELYVIENNE_ERR_INVALID_CONFIG: i32 = -3;
pub const ELYVIENNE_ERR_FILE_NOT_FOUND: i32 = -4;
pub const ELYVIENNE_ERR_CLIENT_ID_MISMATCH: i32 = -5;
pub const ELYVIENNE_ERR_RESOURCE_ID_MISMATCH: i32 = -6;
pub const ELYVIENNE_ERR_AUTHORIZATION_DENIED: i32 = -7;
pub const ELYVIENNE_ERR_CORE_UNAVAILABLE: i32 = -8;
pub const ELYVIENNE_ERR_DECRYPTION_FAILED: i32 = -9;
pub const ELYVIENNE_ERR_INTERNAL: i32 = -10;

const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

#[repr(C)]
pub struct ElyvienneBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl ElyvienneBuffer {
    fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut vec: Vec<u8>) -> Self {
        let len = vec.len();
        let cap = vec.capacity();
        let data = vec.as_mut_ptr();
        let _ = ManuallyDrop::new(vec);
        Self { data, len, cap }
    }
}

pub struct ElyvienneClient {
    runtime: Runtime,
    state: Arc<AgentState>,
    sse_handle: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Deserialize)]
struct FfiConfig {
    core_url: String,
    client_id: String,
    agent_signing_key_hex: String,
    core_public_key_hex: String,
    #[serde(default)]
    storage_root: Option<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_cache_capacity")]
    cache_capacity: usize,
    #[serde(default = "default_cache_ttl_secs")]
    cache_ttl_secs: i64,
    #[serde(default)]
    ca_cert_path: Option<String>,
    #[serde(default)]
    client_identity_pem_path: Option<String>,
    #[serde(default)]
    enable_sse_revocation: bool,
}

const fn default_timeout_ms() -> u64 {
    5_000
}
const fn default_cache_capacity() -> usize {
    1_024
}
const fn default_cache_ttl_secs() -> i64 {
    15
}

#[unsafe(no_mangle)]
pub extern "C" fn elyvienne_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string, and `out_client` must be a valid
/// writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_client_new(
    config_json: *const c_char,
    out_client: *mut *mut ElyvienneClient,
) -> i32 {
    if config_json.is_null() || out_client.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_client = ptr::null_mut();
    }

    let Ok(cfg_str) = (unsafe { CStr::from_ptr(config_json) }).to_str() else {
        return ELYVIENNE_ERR_INVALID_UTF8;
    };

    let Ok(cfg) = serde_json::from_str::<FfiConfig>(cfg_str) else {
        return ELYVIENNE_ERR_INVALID_CONFIG;
    };

    let Ok(signing_key) = SigningKeyPair::from_hex(&cfg.agent_signing_key_hex) else {
        return ELYVIENNE_ERR_INVALID_CONFIG;
    };

    let Ok(core_pub_vec) = hex::decode(cfg.core_public_key_hex.trim()) else {
        return ELYVIENNE_ERR_INVALID_CONFIG;
    };
    let Ok(core_pub_bytes): Result<[u8; 32], _> = core_pub_vec.try_into() else {
        return ELYVIENNE_ERR_INVALID_CONFIG;
    };

    let ca_buf = cfg.ca_cert_path.as_deref().map(PathBuf::from);
    let id_buf = cfg.client_identity_pem_path.as_deref().map(PathBuf::from);
    let mtls = match (&ca_buf, &id_buf) {
        (Some(ca), Some(id)) => Some(CoreMtlsConfig {
            ca_cert_path: ca.as_path(),
            client_identity_pem_path: id.as_path(),
        }),
        _ => None,
    };

    let Ok(core_client) = CoreClient::new(
        cfg.core_url,
        cfg.client_id.clone(),
        signing_key,
        core_pub_bytes,
        Duration::from_millis(cfg.timeout_ms),
        mtls,
    ) else {
        return ELYVIENNE_ERR_INVALID_CONFIG;
    };

    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return ELYVIENNE_ERR_INTERNAL;
    };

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

    let boxed = Box::new(ElyvienneClient {
        runtime,
        state,
        sse_handle,
    });
    unsafe {
        *out_client = Box::into_raw(boxed);
    }
    ELYVIENNE_OK
}

/// # Safety
/// `client` must be a valid pointer returned by `elyvienne_client_new`. `enc_path` must be a
/// valid NUL-terminated UTF-8 path. `expected_resource_id` may be null or a valid UTF-8 string.
/// `out_plaintext` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_decrypt_file(
    client: *const ElyvienneClient,
    enc_path: *const c_char,
    expected_resource_id: *const c_char,
    out_plaintext: *mut ElyvienneBuffer,
) -> i32 {
    if client.is_null() || enc_path.is_null() || out_plaintext.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_plaintext = ElyvienneBuffer::empty();
    }

    let Ok(path_str) = (unsafe { CStr::from_ptr(enc_path) }).to_str() else {
        return ELYVIENNE_ERR_INVALID_UTF8;
    };
    let expected_res = if expected_resource_id.is_null() {
        None
    } else {
        match unsafe { CStr::from_ptr(expected_resource_id) }.to_str() {
            Ok(s) => Some(s),
            Err(_) => return ELYVIENNE_ERR_INVALID_UTF8,
        }
    };

    let Ok(file) = File::open(Path::new(path_str)) else {
        return ELYVIENNE_ERR_FILE_NOT_FOUND;
    };
    let mut reader = BufReader::new(file);
    let client_ref = unsafe { &*client };

    match decrypt_reader_with_state(client_ref, &mut reader, expected_res) {
        Ok(pt) => {
            unsafe {
                *out_plaintext = ElyvienneBuffer::from_vec(pt);
            }
            ELYVIENNE_OK
        }
        Err(code) => code,
    }
}

/// # Safety
/// `client` must be a valid pointer returned by `elyvienne_client_new`. `enc_data` must point to
/// `enc_len` readable bytes. `expected_resource_id` may be null or a valid UTF-8 string.
/// `out_plaintext` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_decrypt_bytes(
    client: *const ElyvienneClient,
    enc_data: *const u8,
    enc_len: usize,
    expected_resource_id: *const c_char,
    out_plaintext: *mut ElyvienneBuffer,
) -> i32 {
    if client.is_null() || enc_data.is_null() || out_plaintext.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_plaintext = ElyvienneBuffer::empty();
    }

    let expected_res = if expected_resource_id.is_null() {
        None
    } else {
        match unsafe { CStr::from_ptr(expected_resource_id) }.to_str() {
            Ok(s) => Some(s),
            Err(_) => return ELYVIENNE_ERR_INVALID_UTF8,
        }
    };

    let slice = unsafe { std::slice::from_raw_parts(enc_data, enc_len) };
    let mut cursor = Cursor::new(slice);
    let client_ref = unsafe { &*client };

    match decrypt_reader_with_state(client_ref, &mut cursor, expected_res) {
        Ok(pt) => {
            unsafe {
                *out_plaintext = ElyvienneBuffer::from_vec(pt);
            }
            ELYVIENNE_OK
        }
        Err(code) => code,
    }
}

/// # Safety
/// `client` must be null or a valid pointer returned by `elyvienne_client_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_cache_clear(client: *const ElyvienneClient) {
    if !client.is_null() {
        let client_ref = unsafe { &*client };
        client_ref.state.auth_cache.clear();
    }
}

/// # Safety
/// `buf` must have been produced by `elyvienne_decrypt_file` or `elyvienne_decrypt_bytes` and
/// must not be freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_buffer_free(buf: ElyvienneBuffer) {
    if !buf.data.is_null() && buf.cap > 0 {
        let mut vec = unsafe { Vec::from_raw_parts(buf.data, buf.len, buf.cap) };
        vec.zeroize();
    }
}

/// # Safety
/// `client` must be null or a valid pointer returned by `elyvienne_client_new`, and must not be
/// freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_client_free(client: *mut ElyvienneClient) {
    if !client.is_null() {
        let mut boxed = unsafe { Box::from_raw(client) };
        if let Some(handle) = boxed.sse_handle.take() {
            handle.abort();
        }
        drop(boxed);
    }
}

fn decrypt_reader_with_state<R: Read>(
    client: &ElyvienneClient,
    reader: &mut R,
    expected_resource_id: Option<&str>,
) -> Result<Vec<u8>, i32> {
    let (header, raw_header) =
        EncHeader::decode(reader).map_err(|_| ELYVIENNE_ERR_DECRYPTION_FAILED)?;

    if header.client_id != client.state.client_id {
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

    let state = &client.state;
    let dek = client.runtime.block_on(async {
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
            .map_err(|e| match e {
                AgentError::Forbidden { .. } => ELYVIENNE_ERR_AUTHORIZATION_DENIED,
                AgentError::ServiceUnavailable(_) => ELYVIENNE_ERR_CORE_UNAVAILABLE,
                _ => ELYVIENNE_ERR_INTERNAL,
            })?;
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
