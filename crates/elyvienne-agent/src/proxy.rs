use crate::cache::{AuthCache, CacheKey};
use crate::core_client::CoreClient;
use crate::error::AgentError;
use crate::metrics::AgentMetrics;
use crate::path::resolve_enc_path;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use elyvienne_crypto::{EncHeader, InMemoryDecryptor, TAG_LEN};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

#[derive(Default)]
pub struct SingleFlight {
    locks: StdMutex<HashMap<CacheKey, Weak<AsyncMutex<()>>>>,
}

impl SingleFlight {
    pub fn lock_for(&self, key: &CacheKey) -> Arc<AsyncMutex<()>> {
        let mut guard = self.locks.lock().expect("single-flight mutex poisoned");
        guard.retain(|_, v| v.strong_count() > 0);
        if let Some(existing) = guard.get(key).and_then(|w| w.upgrade()) {
            return existing;
        }
        let created = Arc::new(AsyncMutex::new(()));
        guard.insert(key.clone(), Arc::downgrade(&created));
        created
    }
}

pub struct AgentState {
    pub client_id: String,
    pub storage_root: PathBuf,
    pub core_client: CoreClient,
    pub auth_cache: AuthCache,
    pub metrics: AgentMetrics,
    pub inflight: SingleFlight,
    pub spa_fallback: bool,
}

pub fn build_agent_router(state: Arc<AgentState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(prometheus_metrics))
        .fallback(handle_protected_request)
        .with_state(state)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn prometheus_metrics(State(state): State<Arc<AgentState>>) -> Response {
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

async fn handle_protected_request(
    State(state): State<Arc<AgentState>>,
    req: Request<Body>,
) -> Result<Response, AgentError> {
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        return Err(AgentError::MethodNotAllowed);
    }

    let req_path = req.uri().path().to_string();
    let range_header = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let (enc_path, normalized_id) = match resolve_enc_path(&state.storage_root, &req_path) {
        Ok(v) => v,
        Err(AgentError::NotFound) if state.spa_fallback && is_extensionless_route(&req_path) => {
            match resolve_enc_path(&state.storage_root, "/index.html") {
                Ok(v) => v,
                Err(e) => {
                    state
                        .metrics
                        .fail_closed_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
            }
        }
        Err(e) => {
            state
                .metrics
                .fail_closed_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    let file = File::open(&enc_path).map_err(|_| AgentError::NotFound)?;
    let mut reader = BufReader::new(file);
    let (header, raw_header) = EncHeader::decode(&mut reader)
        .map_err(|e| AgentError::Internal(format!("invalid .enc header: {e}")))?;

    if header.client_id != state.client_id {
        state
            .metrics
            .fail_closed_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(AgentError::Forbidden {
            code: "CLIENT_ID_MISMATCH".to_string(),
            message: "Encrypted resource belongs to a different client".to_string(),
        });
    }

    if header.resource_id != normalized_id {
        state
            .metrics
            .fail_closed_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(AgentError::Forbidden {
            code: "RESOURCE_ID_MISMATCH".to_string(),
            message: "Encrypted resource metadata does not match requested path".to_string(),
        });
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

    let dek = if let Some(cached) = state.auth_cache.get(&cache_key) {
        state
            .metrics
            .cache_hits_total
            .fetch_add(1, Ordering::Relaxed);
        cached.dek
    } else {
        let sf_lock = state.inflight.lock_for(&cache_key);
        let _sf_guard = sf_lock.lock().await;

        if let Some(cached) = state.auth_cache.get(&cache_key) {
            state
                .metrics
                .cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            cached.dek
        } else {
            state
                .metrics
                .cache_misses_total
                .fetch_add(1, Ordering::Relaxed);
            let (dek, auth_id, expires_at) =
                match state.core_client.authorize_decryption(&header).await {
                    Ok(v) => v,
                    Err(e) => {
                        state
                            .metrics
                            .fail_closed_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                };
            state
                .auth_cache
                .insert(cache_key, dek.clone(), auth_id, expires_at);
            dek
        }
    };

    let content_type = header.content_type.clone();
    let plaintext_size = header.plaintext_size;
    let header_len = raw_header.len();
    let total_chunks = header.chunk_count();
    let decryptor = InMemoryDecryptor::new(header, &raw_header, dek);

    if method == Method::HEAD {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::OK;
        insert_common_headers(resp.headers_mut(), &content_type, plaintext_size);
        return Ok(resp);
    }

    if let Some(range_str) = range_header {
        let (start, end_inclusive) = parse_single_range(&range_str, plaintext_size)?;
        let slice = decryptor
            .decrypt_range(&mut reader, header_len, start, end_inclusive)
            .map_err(|e| AgentError::Internal(format!("range decryption failed: {e}")))?;
        let slice_len = slice.len() as u64;
        state
            .metrics
            .bytes_decrypted_total
            .fetch_add(slice_len, Ordering::Relaxed);
        let bytes = Bytes::copy_from_slice(&slice);
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
        insert_common_headers(resp.headers_mut(), &content_type, slice_len);
        resp.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{plaintext_size}"))
                .map_err(|_| AgentError::Internal("invalid content-range header".to_string()))?,
        );
        return Ok(resp);
    }

    // Verify and decrypt chunk 0 before sending 200 OK so any header/first-chunk corruption
    // fails closed with 500 and releases zero plaintext.
    let chunk0_ct_len = decryptor
        .header()
        .chunk_plaintext_len(0)
        .map_err(|e| AgentError::Internal(e.to_string()))?
        + TAG_LEN;
    let mut chunk0_ct = vec![0u8; chunk0_ct_len];
    reader
        .read_exact(&mut chunk0_ct)
        .map_err(|e| AgentError::Internal(format!("truncated chunk 0: {e}")))?;
    let chunk0_pt = decryptor
        .decrypt_chunk(0, &chunk0_ct)
        .map_err(|e| AgentError::Internal(format!("chunk 0 auth failed: {e}")))?;

    if total_chunks == 1 {
        let mut trailing = [0u8; 1];
        if reader
            .read(&mut trailing)
            .map_err(|e| AgentError::Internal(e.to_string()))?
            > 0
        {
            return Err(AgentError::Internal(
                "unexpected trailing bytes after final chunk".to_string(),
            ));
        }
        state
            .metrics
            .bytes_decrypted_total
            .fetch_add(plaintext_size, Ordering::Relaxed);
        let bytes = Bytes::copy_from_slice(&chunk0_pt);
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = StatusCode::OK;
        insert_common_headers(resp.headers_mut(), &content_type, plaintext_size);
        return Ok(resp);
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let first_chunk_bytes = Bytes::copy_from_slice(&chunk0_pt);

    tokio::task::spawn_blocking(move || {
        if tx.blocking_send(Ok(first_chunk_bytes)).is_err() {
            return;
        }
        for chunk_index in 1..total_chunks {
            let ct_len = match decryptor.header().chunk_plaintext_len(chunk_index) {
                Ok(n) => n + TAG_LEN,
                Err(e) => {
                    let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
                    return;
                }
            };
            let mut ct_buf = vec![0u8; ct_len];
            if let Err(e) = reader.read_exact(&mut ct_buf) {
                let _ = tx.blocking_send(Err(e));
                return;
            }
            match decryptor.decrypt_chunk(chunk_index, &ct_buf) {
                Ok(pt) => {
                    if tx.blocking_send(Ok(Bytes::copy_from_slice(&pt))).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
                    return;
                }
            }
        }
        let mut trailing = [0u8; 1];
        match reader.read(&mut trailing) {
            Ok(0) => {}
            Ok(_) => {
                let _ = tx.blocking_send(Err(std::io::Error::other(
                    "unexpected trailing bytes after final chunk",
                )));
            }
            Err(e) => {
                let _ = tx.blocking_send(Err(e));
            }
        }
    });

    state
        .metrics
        .bytes_decrypted_total
        .fetch_add(plaintext_size, Ordering::Relaxed);
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    insert_common_headers(resp.headers_mut(), &content_type, plaintext_size);
    Ok(resp)
}

fn is_extensionless_route(req_path: &str) -> bool {
    let trimmed = req_path.split('?').next().unwrap_or(req_path);
    let last_seg = trimmed.rsplit('/').next().unwrap_or("");
    !last_seg.contains('.')
}

fn insert_common_headers(headers: &mut HeaderMap, content_type: &str, content_length: u64) {
    if let Ok(val) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn parse_single_range(range_header: &str, total_len: u64) -> Result<(u64, u64), AgentError> {
    if total_len == 0 {
        return Err(AgentError::RangeNotSatisfiable(total_len));
    }
    let spec = range_header
        .trim()
        .strip_prefix("bytes=")
        .ok_or(AgentError::RangeNotSatisfiable(total_len))?;
    if spec.contains(',') {
        return Err(AgentError::RangeNotSatisfiable(total_len));
    }

    let (start_str, end_str) = spec
        .split_once('-')
        .ok_or(AgentError::RangeNotSatisfiable(total_len))?;

    if start_str.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_str
            .parse()
            .map_err(|_| AgentError::RangeNotSatisfiable(total_len))?;
        if suffix == 0 {
            return Err(AgentError::RangeNotSatisfiable(total_len));
        }
        let start = total_len.saturating_sub(suffix);
        Ok((start, total_len - 1))
    } else {
        let start: u64 = start_str
            .parse()
            .map_err(|_| AgentError::RangeNotSatisfiable(total_len))?;
        if start >= total_len {
            return Err(AgentError::RangeNotSatisfiable(total_len));
        }
        let end = if end_str.is_empty() {
            total_len - 1
        } else {
            let parsed_end: u64 = end_str
                .parse()
                .map_err(|_| AgentError::RangeNotSatisfiable(total_len))?;
            parsed_end.min(total_len - 1)
        };
        if start > end {
            return Err(AgentError::RangeNotSatisfiable(total_len));
        }
        Ok((start, end))
    }
}
