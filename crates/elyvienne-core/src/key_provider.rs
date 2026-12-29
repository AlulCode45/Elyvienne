use crate::error::CoreError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use elyvienne_crypto::{ClientKek, MasterKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Pluggable root key protection provider (Local env key, HashiCorp Vault Transit, AWS KMS).
pub trait MasterKeyProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn wrap_kek(&self, kek: &ClientKek) -> Result<Vec<u8>, CoreError>;
    fn unwrap_kek(&self, wrapped: &[u8]) -> Result<ClientKek, CoreError>;
}

/// Default v1/v2 local 256-bit MasterKey provider using AES-256-KW.
pub struct LocalMasterKeyProvider {
    master_key: MasterKey,
}

impl LocalMasterKeyProvider {
    pub fn new(master_key: MasterKey) -> Self {
        Self { master_key }
    }
}

impl MasterKeyProvider for LocalMasterKeyProvider {
    fn provider_name(&self) -> &'static str {
        "local-aes-256-kw"
    }

    fn wrap_kek(&self, kek: &ClientKek) -> Result<Vec<u8>, CoreError> {
        self.master_key
            .wrap_kek(kek)
            .map(|arr| arr.to_vec())
            .map_err(|e| CoreError::Internal(format!("local wrap_kek failed: {e}")))
    }

    fn unwrap_kek(&self, wrapped: &[u8]) -> Result<ClientKek, CoreError> {
        let arr: [u8; 40] = wrapped.try_into().map_err(|_| {
            CoreError::Internal("invalid wrapped KEK length (expected 40 bytes)".to_string())
        })?;
        self.master_key
            .unwrap_kek(&arr)
            .map_err(|e| CoreError::Internal(format!("local unwrap_kek failed: {e}")))
    }
}

/// HashiCorp Vault Transit Engine provider (`/v1/{mount}/encrypt/{key}` & `/decrypt/{key}`).
pub struct VaultTransitKeyProvider {
    vault_addr: String,
    token: Zeroizing<String>,
    mount: String,
    key_name: String,
    http: reqwest::Client,
}

#[derive(Serialize)]
struct VaultEncryptReq<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct VaultEncryptResp {
    data: VaultCiphertextData,
}

#[derive(Deserialize)]
struct VaultCiphertextData {
    ciphertext: String,
}

#[derive(Serialize)]
struct VaultDecryptReq<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize)]
struct VaultDecryptResp {
    data: VaultPlaintextData,
}

#[derive(Deserialize)]
struct VaultPlaintextData {
    plaintext: String,
}

impl VaultTransitKeyProvider {
    pub fn new(
        vault_addr: impl Into<String>,
        token: impl Into<String>,
        mount: impl Into<String>,
        key_name: impl Into<String>,
    ) -> Self {
        Self {
            vault_addr: vault_addr.into().trim_end_matches('/').to_string(),
            token: Zeroizing::new(token.into()),
            mount: mount.into().trim_matches('/').to_string(),
            key_name: key_name.into(),
            http: reqwest::Client::new(),
        }
    }

    pub fn provider_name(&self) -> &'static str {
        "vault-transit"
    }

    pub async fn wrap_kek_vault(&self, kek: &ClientKek) -> Result<String, CoreError> {
        let url = format!(
            "{}/v1/{}/encrypt/{}",
            self.vault_addr, self.mount, self.key_name
        );
        let b64_pt = Zeroizing::new(B64.encode(kek.as_bytes()));
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&VaultEncryptReq {
                plaintext: b64_pt.as_str(),
            })
            .send()
            .await
            .map_err(|e| CoreError::Internal(format!("Vault encrypt request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(CoreError::Internal(format!(
                "Vault encrypt returned HTTP {status}: {body}"
            )));
        }

        let parsed: VaultEncryptResp = resp
            .json()
            .await
            .map_err(|e| CoreError::Internal(format!("invalid Vault encrypt JSON: {e}")))?;
        Ok(parsed.data.ciphertext)
    }

    pub async fn unwrap_kek_vault(&self, ciphertext: &str) -> Result<ClientKek, CoreError> {
        let url = format!(
            "{}/v1/{}/decrypt/{}",
            self.vault_addr, self.mount, self.key_name
        );
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&VaultDecryptReq { ciphertext })
            .send()
            .await
            .map_err(|e| CoreError::Internal(format!("Vault decrypt request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(CoreError::Internal(format!(
                "Vault decrypt returned HTTP {status}: {body}"
            )));
        }

        let parsed: VaultDecryptResp = resp
            .json()
            .await
            .map_err(|e| CoreError::Internal(format!("invalid Vault decrypt JSON: {e}")))?;

        let raw =
            Zeroizing::new(B64.decode(parsed.data.plaintext.trim()).map_err(|_| {
                CoreError::Internal("Vault returned invalid base64 KEK".to_string())
            })?);
        let kek_bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Internal("Vault returned KEK of invalid length".to_string()))?;
        Ok(ClientKek::from_bytes(kek_bytes))
    }

    pub async fn unwrap_master_key_vault(&self, ciphertext: &str) -> Result<MasterKey, CoreError> {
        let unwrapped = self.unwrap_kek_vault(ciphertext).await?;
        Ok(MasterKey::from_bytes(*unwrapped.as_bytes()))
    }
}
