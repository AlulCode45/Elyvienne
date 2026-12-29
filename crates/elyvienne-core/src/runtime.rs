use crate::key_provider::VaultTransitKeyProvider;
use anyhow::{Context, Result, bail};
use elyvienne_crypto::MasterKey;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub version: String,
    pub database_backend: String,
    pub kms_provider: String,
    pub revocation_bus: String,
    pub mtls_enforced: bool,
    pub auth_lease_secs: i64,
}

pub async fn resolve_master_key_from_env() -> Result<(MasterKey, String)> {
    let provider = env::var("ELYVIENNE_KMS_PROVIDER")
        .unwrap_or_else(|_| "local".to_string())
        .trim()
        .to_ascii_lowercase();

    match provider.as_str() {
        "local" | "" => {
            let master_key_hex = env::var("ELYVIENNE_MASTER_KEY_HEX")
                .context("ELYVIENNE_MASTER_KEY_HEX environment variable is required")?;
            let master_key =
                MasterKey::from_hex(&master_key_hex).context("invalid ELYVIENNE_MASTER_KEY_HEX")?;
            Ok((master_key, "local-aes-256-kw".to_string()))
        }
        "vault" | "vault-transit" => {
            let addr = env::var("ELYVIENNE_VAULT_ADDR")
                .context("ELYVIENNE_VAULT_ADDR is required for Vault KMS")?;
            let token = env::var("ELYVIENNE_VAULT_TOKEN")
                .context("ELYVIENNE_VAULT_TOKEN is required for Vault KMS")?;
            let mount = env::var("ELYVIENNE_VAULT_MOUNT").unwrap_or_else(|_| "transit".to_string());
            let key_name = env::var("ELYVIENNE_VAULT_KEY_NAME")
                .unwrap_or_else(|_| "elyvienne-master".to_string());
            let wrapped_master = env::var("ELYVIENNE_VAULT_WRAPPED_MASTER_KEY")
                .context("ELYVIENNE_VAULT_WRAPPED_MASTER_KEY is required for Vault KMS")?;

            let vault = VaultTransitKeyProvider::new(addr, token, mount, key_name);
            let master_key = vault
                .unwrap_master_key_vault(&wrapped_master)
                .await
                .map_err(|e| anyhow::anyhow!("Vault Transit master key bootstrap failed: {e}"))?;
            Ok((master_key, vault.provider_name().to_string()))
        }
        other => {
            bail!("unsupported ELYVIENNE_KMS_PROVIDER '{other}' (expected 'local' or 'vault')")
        }
    }
}

pub fn current_runtime_info(mtls_enforced: bool, auth_lease_secs: i64) -> RuntimeInfo {
    let db_url = env::var("ELYVIENNE_DATABASE_URL").unwrap_or_else(|_| "sqlite".to_string());
    let database_backend =
        if db_url.starts_with("postgres://") || db_url.starts_with("postgresql://") {
            "postgresql".to_string()
        } else {
            "sqlite".to_string()
        };

    let kms_env = env::var("ELYVIENNE_KMS_PROVIDER").unwrap_or_else(|_| "local".to_string());
    let kms_provider = match kms_env.trim().to_ascii_lowercase().as_str() {
        "vault" | "vault-transit" => "vault-transit".to_string(),
        _ => "local-aes-256-kw".to_string(),
    };

    let revocation_bus = match env::var("ELYVIENNE_REDIS_URL") {
        Ok(url) if !url.trim().is_empty() => "redis-pubsub".to_string(),
        _ => "in-memory-broadcast".to_string(),
    };

    RuntimeInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        database_backend,
        kms_provider,
        revocation_bus,
        mtls_enforced,
        auth_lease_secs,
    }
}
