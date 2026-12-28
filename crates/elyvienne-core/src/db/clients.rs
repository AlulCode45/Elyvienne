use super::models::ClientRecord;
use super::{CoreRepository, now_rfc3339, parse_client_status};
use crate::error::CoreError;
use elyvienne_common::api::ClientSummary;
use elyvienne_common::domain::{ClientStatus, KeyVersion};
use elyvienne_crypto::{ClientKek, MasterKey};

type ClientRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
);

type ClientListRow = (
    String,
    String,
    String,
    i64,
    String,
    Option<String>,
    String,
    String,
);

impl CoreRepository {
    pub async fn create_client(
        &self,
        client_id: &str,
        name: &str,
        mtls_cert_sha256: &str,
        ed25519_public_key: &str,
        expires_at: Option<&str>,
        master_key: &MasterKey,
    ) -> Result<(ClientRecord, KeyVersion), CoreError> {
        let now = now_rfc3339();
        let kek = ClientKek::generate();
        let wrapped_kek = master_key
            .wrap_kek(&kek)
            .map_err(|e| CoreError::Internal(e.to_string()))?;

        let mut tx = self.pool.begin().await?;

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT client_id FROM clients WHERE client_id = ?")
                .bind(client_id)
                .fetch_optional(&mut *tx)
                .await?;
        if existing.is_some() {
            return Err(CoreError::conflict(
                "CLIENT_ALREADY_EXISTS",
                format!("client '{client_id}' already exists"),
            ));
        }

        let fp_existing: Option<(String,)> =
            sqlx::query_as("SELECT client_id FROM clients WHERE mtls_cert_sha256 = ?")
                .bind(mtls_cert_sha256)
                .fetch_optional(&mut *tx)
                .await?;
        if fp_existing.is_some() {
            return Err(CoreError::conflict(
                "DUPLICATE_CERT_FINGERPRINT",
                "mTLS certificate fingerprint is already registered",
            ));
        }

        sqlx::query(
            "INSERT INTO clients (client_id, name, status, mtls_cert_sha256, ed25519_public_key, expires_at, created_at, updated_at)
             VALUES (?, ?, 'ACTIVE', ?, ?, ?, ?, ?)",
        )
        .bind(client_id)
        .bind(name)
        .bind(mtls_cert_sha256)
        .bind(ed25519_public_key)
        .bind(expires_at)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        let initial_version: KeyVersion = 1;
        sqlx::query(
            "INSERT INTO client_keys (client_id, key_version, wrapped_kek, status, created_at)
             VALUES (?, ?, ?, 'ACTIVE', ?)",
        )
        .bind(client_id)
        .bind(i64::from(initial_version))
        .bind(wrapped_kek.as_slice())
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok((
            ClientRecord {
                client_id: client_id.to_string(),
                name: name.to_string(),
                status: ClientStatus::Active,
                mtls_cert_sha256: mtls_cert_sha256.to_string(),
                ed25519_public_key: ed25519_public_key.to_string(),
                expires_at: expires_at.map(ToString::to_string),
                created_at: now.clone(),
                updated_at: now,
            },
            initial_version,
        ))
    }

    pub async fn get_client(&self, client_id: &str) -> Result<ClientRecord, CoreError> {
        let row: Option<ClientRow> = sqlx::query_as(
            "SELECT client_id, name, status, mtls_cert_sha256, ed25519_public_key, expires_at, created_at, updated_at
             FROM clients WHERE client_id = ?",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((
            cid,
            name,
            status_str,
            mtls_cert_sha256,
            ed25519_public_key,
            expires_at,
            created_at,
            updated_at,
        )) = row
        else {
            return Err(CoreError::not_found(
                "CLIENT_NOT_FOUND",
                format!("client '{client_id}' not found"),
            ));
        };

        let status = parse_client_status(&status_str)?;
        Ok(ClientRecord {
            client_id: cid,
            name,
            status,
            mtls_cert_sha256,
            ed25519_public_key,
            expires_at,
            created_at,
            updated_at,
        })
    }

    pub async fn update_client_status(
        &self,
        client_id: &str,
        new_status: ClientStatus,
    ) -> Result<ClientRecord, CoreError> {
        if new_status == ClientStatus::Revoked {
            return self.revoke_client(client_id).await;
        }

        let current = self.get_client(client_id).await?;
        if current.status == ClientStatus::Revoked {
            return Err(CoreError::conflict(
                "CLIENT_PERMANENTLY_REVOKED",
                "a revoked client cannot be reactivated",
            ));
        }

        let now = now_rfc3339();
        let status_str = new_status.to_string();
        sqlx::query("UPDATE clients SET status = ?, updated_at = ? WHERE client_id = ?")
            .bind(&status_str)
            .bind(&now)
            .bind(client_id)
            .execute(&self.pool)
            .await?;

        self.get_client(client_id).await
    }

    pub async fn update_client_credentials(
        &self,
        client_id: &str,
        mtls_cert_sha256: Option<&str>,
        ed25519_public_key: Option<&str>,
        expires_at: Option<&str>,
        clear_expires_at: bool,
    ) -> Result<ClientSummary, CoreError> {
        let current = self.get_client(client_id).await?;
        if current.status == ClientStatus::Revoked {
            return Err(CoreError::conflict(
                "CLIENT_PERMANENTLY_REVOKED",
                "cannot update credentials of a revoked client",
            ));
        }

        let new_fp = mtls_cert_sha256.unwrap_or(&current.mtls_cert_sha256);
        let new_pub = ed25519_public_key.unwrap_or(&current.ed25519_public_key);
        let new_exp = if clear_expires_at {
            None
        } else {
            expires_at.or(current.expires_at.as_deref())
        };

        if let Some(fp) = mtls_cert_sha256 {
            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT client_id FROM clients WHERE mtls_cert_sha256 = ? AND client_id != ?",
            )
            .bind(fp)
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await?;
            if existing.is_some() {
                return Err(CoreError::conflict(
                    "DUPLICATE_CERT_FINGERPRINT",
                    "mTLS certificate fingerprint is already registered",
                ));
            }
        }

        let now = now_rfc3339();
        sqlx::query(
            "UPDATE clients
             SET mtls_cert_sha256 = ?, ed25519_public_key = ?, expires_at = ?, updated_at = ?
             WHERE client_id = ?",
        )
        .bind(new_fp)
        .bind(new_pub)
        .bind(new_exp)
        .bind(&now)
        .bind(client_id)
        .execute(&self.pool)
        .await?;

        let updated = self.get_client(client_id).await?;
        let active_key_version = self.get_active_key_version(client_id).await?;

        Ok(ClientSummary {
            client_id: updated.client_id,
            name: updated.name,
            status: updated.status,
            active_key_version,
            mtls_cert_sha256: updated.mtls_cert_sha256,
            expires_at: updated.expires_at,
            created_at: updated.created_at,
            updated_at: updated.updated_at,
        })
    }

    pub async fn revoke_client(&self, client_id: &str) -> Result<ClientRecord, CoreError> {
        let _ = self.get_client(client_id).await?;
        let now = now_rfc3339();
        let mut tx = self.pool.begin().await?;

        sqlx::query("UPDATE clients SET status = 'REVOKED', updated_at = ? WHERE client_id = ?")
            .bind(&now)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE client_keys SET status = 'REVOKED', revoked_at = ?
             WHERE client_id = ? AND status != 'REVOKED'",
        )
        .bind(&now)
        .bind(client_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.get_client(client_id).await
    }

    pub async fn list_clients(&self) -> Result<Vec<ClientSummary>, CoreError> {
        let rows: Vec<ClientListRow> = sqlx::query_as(
            "SELECT
                c.client_id,
                c.name,
                c.status,
                COALESCE(
                    (SELECT MAX(k.key_version) FROM client_keys k WHERE k.client_id = c.client_id AND k.status = 'ACTIVE'),
                    (SELECT COALESCE(MAX(k.key_version), 0) FROM client_keys k WHERE k.client_id = c.client_id)
                ) AS active_key_version,
                c.mtls_cert_sha256,
                c.expires_at,
                c.created_at,
                c.updated_at
             FROM clients c
             ORDER BY c.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(
                |(
                    client_id,
                    name,
                    status_str,
                    active_key_version,
                    mtls_cert_sha256,
                    expires_at,
                    created_at,
                    updated_at,
                )| {
                    Ok(ClientSummary {
                        client_id,
                        name,
                        status: parse_client_status(&status_str)?,
                        active_key_version: active_key_version as KeyVersion,
                        mtls_cert_sha256,
                        expires_at,
                        created_at,
                        updated_at,
                    })
                },
            )
            .collect()
    }
}
