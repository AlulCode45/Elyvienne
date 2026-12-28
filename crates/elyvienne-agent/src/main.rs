use anyhow::{Context, Result};
use elyvienne_agent::cache::AuthCache;
use elyvienne_agent::core_client::{CoreClient, CoreMtlsConfig, spawn_revocation_listener};
use elyvienne_agent::metrics::AgentMetrics;
use elyvienne_agent::proxy::{AgentState, SingleFlight, build_agent_router};
use elyvienne_crypto::SigningKeyPair;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let bind_addr =
        env::var("ELYVIENNE_AGENT_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let client_id = env::var("ELYVIENNE_CLIENT_ID")
        .context("ELYVIENNE_CLIENT_ID environment variable is required")?;
    let storage_root = PathBuf::from(
        env::var("ELYVIENNE_STORAGE_ROOT")
            .context("ELYVIENNE_STORAGE_ROOT environment variable is required")?,
    );
    let core_url = env::var("ELYVIENNE_CORE_URL")
        .context("ELYVIENNE_CORE_URL environment variable is required")?;

    let agent_signing_hex = env::var("ELYVIENNE_AGENT_SIGNING_KEY_HEX")
        .context("ELYVIENNE_AGENT_SIGNING_KEY_HEX environment variable is required")?;
    let agent_signing_key = SigningKeyPair::from_hex(&agent_signing_hex)
        .context("invalid ELYVIENNE_AGENT_SIGNING_KEY_HEX")?;

    let core_pub_hex = env::var("ELYVIENNE_CORE_PUBLIC_KEY_HEX")
        .context("ELYVIENNE_CORE_PUBLIC_KEY_HEX environment variable is required")?;
    let core_pub_bytes: [u8; 32] = hex::decode(core_pub_hex.trim())
        .context("invalid ELYVIENNE_CORE_PUBLIC_KEY_HEX")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("ELYVIENNE_CORE_PUBLIC_KEY_HEX must be 32 bytes"))?;

    let timeout_ms: u64 = env::var("ELYVIENNE_CORE_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);
    let cache_capacity: usize = env::var("ELYVIENNE_CACHE_CAPACITY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_024);
    let cache_ttl_secs: i64 = env::var("ELYVIENNE_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15);
    let spa_fallback = env::var("ELYVIENNE_SPA_FALLBACK")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let ca_cert_path = env::var("ELYVIENNE_TLS_CA_CERT").ok().map(PathBuf::from);
    let client_id_pem_path = env::var("ELYVIENNE_TLS_CLIENT_IDENTITY_PEM")
        .ok()
        .map(PathBuf::from);

    let mtls_cfg = match (&ca_cert_path, &client_id_pem_path) {
        (Some(ca), Some(id)) => Some(CoreMtlsConfig {
            ca_cert_path: ca.as_path(),
            client_identity_pem_path: id.as_path(),
        }),
        _ => None,
    };

    let core_client = CoreClient::new(
        core_url,
        client_id.clone(),
        agent_signing_key,
        core_pub_bytes,
        Duration::from_millis(timeout_ms),
        mtls_cfg,
    )?;

    let state = Arc::new(AgentState {
        client_id,
        storage_root,
        core_client,
        auth_cache: AuthCache::new(cache_capacity, cache_ttl_secs),
        metrics: AgentMetrics::default(),
        inflight: SingleFlight::default(),
        spa_fallback,
    });

    let _sse_handle = spawn_revocation_listener(state.clone());

    let app = build_agent_router(state);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    tracing::info!(bind = %bind_addr, "starting Elyvienne Agent gateway");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received, draining Elyvienne Agent");
}
