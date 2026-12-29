use anyhow::{Context, Result, bail};
use elyvienne_core::db::CoreRepository;
use elyvienne_core::metrics::CoreMetrics;
use elyvienne_core::ratelimit::{DEFAULT_RATE_LIMIT_PER_MIN, RateLimiter};
use elyvienne_core::replay::ReplayCache;
use elyvienne_core::revocation_bus::spawn_redis_bridge;
use elyvienne_core::routes::build_router;
use elyvienne_core::runtime::resolve_master_key_from_env;
use elyvienne_core::state::CoreState;
use elyvienne_core::tls::{build_mtls_server_config, serve_mtls_with_shutdown};
use elyvienne_crypto::SigningKeyPair;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let bind_addr = env::var("ELYVIENNE_CORE_BIND").unwrap_or_else(|_| "0.0.0.0:8443".to_string());
    let database_url = env::var("ELYVIENNE_DATABASE_URL")
        .unwrap_or_else(|_| "sqlite://elyvienne_core.db".to_string());

    let (master_key, kms_name) = resolve_master_key_from_env().await?;
    tracing::info!(kms_provider = %kms_name, "initialized MasterKeyProvider");

    let signing_key_hex = env::var("ELYVIENNE_CORE_SIGNING_KEY_HEX")
        .context("ELYVIENNE_CORE_SIGNING_KEY_HEX environment variable is required")?;
    let core_signing_key = SigningKeyPair::from_hex(&signing_key_hex)
        .context("invalid ELYVIENNE_CORE_SIGNING_KEY_HEX")?;

    let admin_token = Zeroizing::new(
        env::var("ELYVIENNE_ADMIN_TOKEN")
            .context("ELYVIENNE_ADMIN_TOKEN environment variable is required")?,
    );

    let auth_lease_secs: i64 = env::var("ELYVIENNE_AUTH_LEASE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    let allow_insecure_http = env::var("ELYVIENNE_ALLOW_INSECURE_HTTP")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let rate_limit_per_min: u64 = env::var("ELYVIENNE_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RATE_LIMIT_PER_MIN);

    let revocation_tx = CoreState::new_revocation_channel();
    let _redis_handles = if let Ok(redis_addr) = env::var("ELYVIENNE_REDIS_URL")
        && !redis_addr.trim().is_empty()
    {
        let channel = env::var("ELYVIENNE_REDIS_CHANNEL")
            .unwrap_or_else(|_| "elyvienne:revocations".to_string());
        let node_id = Uuid::now_v7().to_string();
        tracing::info!(redis = %redis_addr, channel = %channel, "enabling Redis Pub/Sub revocation bridge");
        Some(spawn_redis_bridge(
            redis_addr,
            channel,
            node_id,
            revocation_tx.clone(),
        ))
    } else {
        None
    };

    let repo = CoreRepository::connect_and_migrate(&database_url).await?;
    let state = Arc::new(CoreState {
        repo,
        master_key,
        core_signing_key,
        admin_token,
        replay_cache: ReplayCache::default(),
        rate_limiter: RateLimiter::new(rate_limit_per_min, 60),
        auth_lease_secs,
        require_mtls: !allow_insecure_http,
        metrics: CoreMetrics::default(),
        revocation_tx,
    });

    let app = build_router(state);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    if allow_insecure_http {
        tracing::warn!(
            bind = %bind_addr,
            "starting Elyvienne Core in INSECURE HTTP dev mode (mTLS disabled)"
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    } else {
        let ca_cert = PathBuf::from(
            env::var("ELYVIENNE_TLS_CA_CERT")
                .context("ELYVIENNE_TLS_CA_CERT is required when mTLS is enabled")?,
        );
        let server_cert = PathBuf::from(
            env::var("ELYVIENNE_TLS_SERVER_CERT")
                .context("ELYVIENNE_TLS_SERVER_CERT is required when mTLS is enabled")?,
        );
        let server_key = PathBuf::from(
            env::var("ELYVIENNE_TLS_SERVER_KEY")
                .context("ELYVIENNE_TLS_SERVER_KEY is required when mTLS is enabled")?,
        );

        if !ca_cert.exists() || !server_cert.exists() || !server_key.exists() {
            bail!("one or more TLS certificate/key files do not exist");
        }

        let tls_config = build_mtls_server_config(&ca_cert, &server_cert, &server_key)?;
        tracing::info!(bind = %bind_addr, "starting Elyvienne Core with TLS 1.3 mTLS");
        serve_mtls_with_shutdown(listener, tls_config, app, shutdown_signal()).await?;
    }

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received, draining Elyvienne Core");
}
