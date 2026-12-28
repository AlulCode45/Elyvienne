use super::models::ClientKeyRecord;
use super::{CoreRepository, now_rfc3339, parse_key_status};
use crate::error::CoreError;
use elyvienne_common::api::ClientKeySummary;
use elyvienne_common::domain::{ClientStatus, KeyStatus, KeyVersion};
use elyvienne_crypto::{ClientKek, MasterKey};

type ClientKeySummaryRow = (i64, String, String, Option<String>, Option<String>);

impl CoreRepository {
    pub async fn get_active_key_version(&self, client_id: &str) -> Result<KeyVersion, CoreError> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT key_version FROM client_keys
             WHERE client_id = ? AND status = 'ACTIVE'
             ORDER BY key_version DESC LIMIT 1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((v,)) => Ok(v as KeyVersion),
            None => {
                // Fallback to latest key version if all keys are revoked/decrypt-only
                let latest: Option<(i64,)> = sqlx::query_as(
                    "SELECT COALESCE(MAX(key_version), 0) FROM client_keys WHERE client_id = ?",
                )
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await?;
                Ok(latest.map(|(v,)| v as KeyVersion).unwrap_or(0))
            }
        }
    }

    pub async fn get_client_key(
        &self,
        client_id: &str,
        key_version: KeyVersion,
    ) -> Result<ClientKeyRecord, CoreError> {
        let row: Option<(String, i64, Vec<u8>, String, String)> = sqlx::query_as(
            "SELECT client_id, key_version, wrapped_kek, status, created_at
             FROM client_keys WHERE client_id = ? AND key_version = ?",
        )
        .bind(client_id)
        .bind(i64::from(key_version))
        .fetch_optional(&self.pool)
        .await?;

        let Some((cid, kv, wrapped_vec, status_str, created_at)) = row else {
            return Err(CoreError::not_found(
                "KEY_VERSION_NOT_FOUND",
                format!("key version {key_version} not found for client '{client_id}'"),
            ));
        };

        let wrapped_kek: [u8; 40] = wrapped_vec
            .try_into()
            .map_err(|_| CoreError::Internal("corrupted wrapped_kek length in DB".to_string()))?;

        Ok(ClientKeyRecord {
            client_id: cid,
            key_version: kv as KeyVersion,
            wrapped_kek,
            status: parse_key_status(&status_str)?,
            created_at,
        })
    }

    pub async fn rotate_client_key(
        &self,
        client_id: &str,
        emergency: bool,
        master_key: &MasterKey,
    ) -> Result<(KeyVersion, KeyVersion, KeyStatus), CoreError> {
        let client = self.get_client(client_id).await?;
        if client.status == ClientStatus::Revoked {
            return Err(CoreError::forbidden(
                "CLIENT_REVOKED",
                "cannot rotate keys for a revoked client",
            ));
        }

        let now = now_rfc3339();
        let new_kek = ClientKek::generate();
        let wrapped_kek = master_key
            .wrap_kek(&new_kek)
            .map_err(|e| CoreError::Internal(e.to_string()))?;

        let mut tx = self.pool.begin().await?;

        let max_ver_row: (i64,) = sqlx::query_as(
            "SELECT COALESCE(MAX(key_version), 0) FROM client_keys WHERE client_id = ?",
        )
        .bind(client_id)
        .fetch_one(&mut *tx)
        .await?;
        let previous_version = max_ver_row.0 as KeyVersion;
        let new_version = previous_version + 1;

        let prev_status = if emergency {
            KeyStatus::Revoked
        } else {
            KeyStatus::DecryptOnly
        };
        let prev_status_str = prev_status.to_string();

        if emergency {
            sqlx::query(
                "UPDATE client_keys SET status = ?, rotated_at = ?, revoked_at = ?
                 WHERE client_id = ? AND status = 'ACTIVE'",
            )
            .bind(&prev_status_str)
            .bind(&now)
            .bind(&now)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "UPDATE client_keys SET status = ?, rotated_at = ?
                 WHERE client_id = ? AND status = 'ACTIVE'",
            )
            .bind(&prev_status_str)
            .bind(&now)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO client_keys (client_id, key_version, wrapped_kek, status, created_at)
             VALUES (?, ?, ?, 'ACTIVE', ?)",
        )
        .bind(client_id)
        .bind(i64::from(new_version))
        .bind(wrapped_kek.as_slice())
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE clients SET updated_at = ? WHERE client_id = ?")
            .bind(&now)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        Ok((previous_version, new_version, prev_status))
    }

    pub async fn list_client_keys(
        &self,
        client_id: &str,
    ) -> Result<Vec<ClientKeySummary>, CoreError> {
        let _ = self.get_client(client_id).await?;
        let rows: Vec<ClientKeySummaryRow> = sqlx::query_as(
            "SELECT key_version, status, created_at, rotated_at, revoked_at
             FROM client_keys
             WHERE client_id = ?
             ORDER BY key_version DESC",
        )
        .bind(client_id)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(kv, status_str, created_at, rotated_at, revoked_at)| {
                Ok(ClientKeySummary {
                    key_version: kv as KeyVersion,
                    status: parse_key_status(&status_str)?,
                    created_at,
                    rotated_at,
                    revoked_at,
                })
            })
            .collect()
    }
}
