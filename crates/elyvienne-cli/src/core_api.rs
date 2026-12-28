use anyhow::{Context, Result, bail};
use elyvienne_common::api::{KeyExportRequest, KeyExportResponse};
use elyvienne_common::domain::KeyVersion;

pub fn fetch_kek_from_core(
    core_url: &str,
    admin_token: &str,
    client_id: &str,
    key_version: Option<KeyVersion>,
) -> Result<KeyExportResponse> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let endpoint = format!(
            "{}/api/v1/clients/{client_id}/keys/export",
            core_url.trim_end_matches('/')
        );
        let resp = reqwest::Client::new()
            .post(&endpoint)
            .bearer_auth(admin_token)
            .json(&KeyExportRequest { key_version })
            .send()
            .await
            .context("failed to contact Elyvienne Core for KEK export")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Core returned HTTP {status} during KEK export: {body}");
        }

        resp.json::<KeyExportResponse>()
            .await
            .context("invalid KEK export JSON from Core")
    })
}
