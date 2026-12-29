use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiemEvent {
    pub event_type: String,
    pub client_id: Option<String>,
    pub resource_id: Option<String>,
    pub actor: String,
    pub outcome: String,
    pub detail: serde_json::Value,
    pub timestamp: String,
}

#[derive(Clone)]
pub struct SiemWebhookNotifier {
    webhook_url: String,
    hmac_secret: Option<Zeroizing<String>>,
    http: reqwest::Client,
}

impl SiemWebhookNotifier {
    pub fn new(webhook_url: impl Into<String>, hmac_secret: Option<String>) -> Self {
        Self {
            webhook_url: webhook_url.into(),
            hmac_secret: hmac_secret.map(Zeroizing::new),
            http: reqwest::Client::new(),
        }
    }

    pub fn from_env() -> Option<Self> {
        let url = env::var("ELYVIENNE_SIEM_WEBHOOK_URL").ok()?;
        if url.trim().is_empty() {
            return None;
        }
        let secret = env::var("ELYVIENNE_SIEM_HMAC_SECRET")
            .ok()
            .filter(|s| !s.is_empty());
        Some(Self::new(url, secret))
    }

    pub fn sign_payload(&self, body: &[u8]) -> Option<String> {
        let secret = self.hmac_secret.as_ref()?;
        let mac = hmac_sha256(secret.as_bytes(), body);
        Some(format!("sha256={}", hex::encode(mac)))
    }

    pub async fn send_event(&self, event: &SiemEvent) -> Result<(), String> {
        let body = serde_json::to_vec(event).map_err(|e| e.to_string())?;
        let mut req = self
            .http
            .post(&self.webhook_url)
            .header("Content-Type", "application/json");
        if let Some(sig) = self.sign_payload(&body) {
            req = req.header("X-Elyvienne-Signature", sig);
        }
        let resp = req.body(body).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("SIEM webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut padded_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&hashed);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}
