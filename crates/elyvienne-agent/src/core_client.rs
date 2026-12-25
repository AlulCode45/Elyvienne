use crate::error::AgentError;
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use elyvienne_common::api::{
    ApiErrorEnvelope, AuthenticateRequest, AuthenticateResponse, DecryptAuthorizeRequest,
    DecryptAuthorizeResponse,
};
use elyvienne_crypto::{
    DataEncryptionKey, EncHeader, SigningKeyPair, TransportEphemeralKeyPair,
    canonical_authenticate_payload, canonical_authorize_request_payload,
    canonical_authorize_response_payload, verify_signature,
};
use reqwest::{Certificate, Client, Identity};
use std::path::Path;
use std::time::Duration;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub struct CoreMtlsConfig<'a> {
    pub ca_cert_path: &'a Path,
    pub client_identity_pem_path: &'a Path,
}

pub struct CoreClient {
    http: Client,
    core_base_url: String,
    client_id: String,
    agent_signing_key: SigningKeyPair,
    core_verifying_pubkey: [u8; 32],
    concurrency_limit: Semaphore,
}

impl CoreClient {
    pub fn new(
        core_base_url: String,
        client_id: String,
        agent_signing_key: SigningKeyPair,
        core_verifying_pubkey: [u8; 32],
        timeout: Duration,
        mtls: Option<CoreMtlsConfig<'_>>,
    ) -> Result<Self> {
        let mut builder = Client::builder().timeout(timeout);

        if let Some(tls) = mtls {
            let ca_pem = std::fs::read(tls.ca_cert_path).with_context(|| {
                format!("failed to read CA cert {}", tls.ca_cert_path.display())
            })?;
            let ca_cert = Certificate::from_pem(&ca_pem).context("failed to parse CA cert PEM")?;

            let id_pem = std::fs::read(tls.client_identity_pem_path).with_context(|| {
                format!(
                    "failed to read client identity PEM {}",
                    tls.client_identity_pem_path.display()
                )
            })?;
            let identity =
                Identity::from_pem(&id_pem).context("failed to parse client identity PEM")?;

            builder = builder
                .use_rustls_tls()
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .add_root_certificate(ca_cert)
                .identity(identity);
        }

        let http = builder.build().context("failed to build reqwest client")?;

        Ok(Self {
            http,
            core_base_url: core_base_url.trim_end_matches('/').to_string(),
            client_id,
            agent_signing_key,
            core_verifying_pubkey,
            concurrency_limit: Semaphore::new(32),
        })
    }

    pub async fn authenticate(&self) -> Result<AuthenticateResponse, AgentError> {
        let request_id = Uuid::now_v7().to_string();
        let timestamp = Utc::now().timestamp();
        let payload = canonical_authenticate_payload(&self.client_id, &request_id, timestamp);
        let sig = self.agent_signing_key.sign(&payload);

        let body = AuthenticateRequest {
            client_id: self.client_id.clone(),
            request_id,
            timestamp,
            signature: B64.encode(sig),
        };

        let url = format!("{}/api/v1/agent/authenticate", self.core_base_url);
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::ServiceUnavailable(format!("{e:?}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_env = resp.json::<ApiErrorEnvelope>().await.ok();
            let (code, msg) = match err_env {
                Some(e) => (e.error.code, e.error.message),
                None => (
                    format!("CORE_HTTP_{}", status.as_u16()),
                    "Core rejected authentication".to_string(),
                ),
            };
            return Err(AgentError::Forbidden { code, message: msg });
        }

        resp.json::<AuthenticateResponse>()
            .await
            .map_err(|e| AgentError::ServiceUnavailable(format!("invalid core response: {e}")))
    }

    pub async fn authorize_decryption(
        &self,
        header: &EncHeader,
    ) -> Result<(DataEncryptionKey, String, DateTime<Utc>), AgentError> {
        let eph = TransportEphemeralKeyPair::generate();
        let request_id = Uuid::now_v7().to_string();
        let timestamp = Utc::now().timestamp();

        let wrapped_dek_b64 = B64.encode(header.wrapped_dek);
        let agent_eph_b64 = B64.encode(eph.public_key_bytes());

        let req_payload = canonical_authorize_request_payload(
            &self.client_id,
            &header.resource_id,
            header.key_version,
            &wrapped_dek_b64,
            &agent_eph_b64,
            &request_id,
            timestamp,
        );
        let sig = self.agent_signing_key.sign(&req_payload);

        let body = DecryptAuthorizeRequest {
            client_id: self.client_id.clone(),
            resource_id: header.resource_id.clone(),
            key_version: header.key_version,
            wrapped_dek: wrapped_dek_b64,
            agent_ephemeral_pubkey: agent_eph_b64,
            request_id: request_id.clone(),
            timestamp,
            signature: B64.encode(sig),
        };

        let _permit = self
            .concurrency_limit
            .acquire()
            .await
            .map_err(|e| AgentError::ServiceUnavailable(e.to_string()))?;

        let url = format!("{}/api/v1/decrypt/authorize", self.core_base_url);
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::ServiceUnavailable(format!("{e:?}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_env = resp.json::<ApiErrorEnvelope>().await.ok();
            let (code, msg) = match err_env {
                Some(e) => (e.error.code, e.error.message),
                None => (
                    format!("CORE_HTTP_{}", status.as_u16()),
                    "Core denied decryption authorization".to_string(),
                ),
            };
            return Err(AgentError::Forbidden { code, message: msg });
        }

        let auth_resp = resp
            .json::<DecryptAuthorizeResponse>()
            .await
            .map_err(|e| AgentError::ServiceUnavailable(format!("invalid core response: {e}")))?;

        if !auth_resp.authorized {
            return Err(AgentError::Forbidden {
                code: "NOT_AUTHORIZED".to_string(),
                message: "Core returned authorized=false".to_string(),
            });
        }

        let resp_payload = canonical_authorize_response_payload(
            &auth_resp.authorization_id,
            &self.client_id,
            &header.resource_id,
            header.key_version,
            &request_id,
            &auth_resp.expires_at,
            &auth_resp.core_ephemeral_pubkey,
            &auth_resp.transport_wrapped_dek,
        );

        let core_sig: [u8; 64] = B64
            .decode(auth_resp.core_signature.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                AgentError::ServiceUnavailable("malformed core Ed25519 signature".to_string())
            })?;

        verify_signature(&self.core_verifying_pubkey, &resp_payload, &core_sig).map_err(|_| {
            AgentError::ServiceUnavailable(
                "core response signature verification failed".to_string(),
            )
        })?;

        let core_eph_pub: [u8; 32] = B64
            .decode(auth_resp.core_ephemeral_pubkey.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                AgentError::ServiceUnavailable("malformed core_ephemeral_pubkey".to_string())
            })?;

        let transport_wrapped: [u8; 40] = B64
            .decode(auth_resp.transport_wrapped_dek.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| {
                AgentError::ServiceUnavailable("malformed transport_wrapped_dek".to_string())
            })?;

        let dek = eph
            .unwrap_dek(
                &core_eph_pub,
                &transport_wrapped,
                &self.client_id,
                &header.resource_id,
                &request_id,
            )
            .map_err(|e| AgentError::Internal(format!("failed to unwrap transport DEK: {e}")))?;

        let expires_at = DateTime::parse_from_rfc3339(&auth_resp.expires_at)
            .map_err(|_| {
                AgentError::ServiceUnavailable("invalid expires_at from core".to_string())
            })?
            .with_timezone(&Utc);

        Ok((dek, auth_resp.authorization_id, expires_at))
    }
}
