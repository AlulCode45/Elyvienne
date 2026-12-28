use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct FfiConfig {
    pub core_url: String,
    pub client_id: String,
    pub agent_signing_key_hex: String,
    pub core_public_key_hex: String,
    #[serde(default)]
    pub storage_root: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_cache_capacity")]
    pub cache_capacity: usize,
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: i64,
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub client_identity_pem_path: Option<String>,
    #[serde(default)]
    pub enable_sse_revocation: bool,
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
