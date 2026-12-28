use crate::error::CoreError;
use chrono::{DateTime, Utc};
use elyvienne_common::api::{
    AuditLogItem, AuthorizationLogItem, ClientKeySummary, ClientSummary, DashboardOverviewResponse,
};
use elyvienne_common::domain::{ClientStatus, KeyStatus, KeyVersion};
use elyvienne_crypto::{ClientKek, MasterKey};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::str::FromStr;
use std::time::Duration;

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

type AuditLogRow = (
    i64,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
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

type ClientKeySummaryRow = (i64, String, String, Option<String>, Option<String>);

type AuthorizationRow = (
    String,
    String,
    String,
    i64,
    String,
    String,
    Option<String>,
    String,
    String,
);

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub client_id: String,
    pub name: String,
    pub status: ClientStatus,
    pub mtls_cert_sha256: String,
    pub ed25519_public_key: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ClientKeyRecord {
    pub client_id: String,
    pub key_version: KeyVersion,
    pub wrapped_kek: [u8; 40],
    pub status: KeyStatus,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditLogRecord {
    pub id: i64,
    pub event_type: String,
    pub client_id: Option<String>,
    pub resource_id: Option<String>,
    pub actor: String,
    pub outcome: String,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Clone)]
pub struct CoreRepository {
    pool: SqlitePool,
}

impl CoreRepository {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self, CoreError> {
        let is_in_memory = database_url == "sqlite::memory:";
        let mut options = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| CoreError::Internal(format!("invalid database url: {e}")))?
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        if !is_in_memory {
            options = options.journal_mode(SqliteJournalMode::Wal);
        }

        let pool = SqlitePoolOptions::new()
            .max_connections(if is_in_memory { 1 } else { 10 })
            .connect_with(options)
            .await?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| CoreError::Internal(format!("migration failed: {e}")))?;

        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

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

    #[allow(clippy::too_many_arguments)]
    pub async fn record_authorization(
        &self,
        authorization_id: &str,
        client_id: &str,
        resource_id: &str,
        key_version: KeyVersion,
        request_id: &str,
        decision: &str,
        deny_reason: Option<&str>,
        issued_at: &str,
        expires_at: &str,
    ) -> Result<(), CoreError> {
        sqlx::query(
            "INSERT INTO authorizations (authorization_id, client_id, resource_id, key_version, request_id, decision, deny_reason, issued_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(authorization_id)
        .bind(client_id)
        .bind(resource_id)
        .bind(i64::from(key_version))
        .bind(request_id)
        .bind(decision)
        .bind(deny_reason)
        .bind(issued_at)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn record_audit_log(
        &self,
        event_type: &str,
        client_id: Option<&str>,
        resource_id: Option<&str>,
        actor: &str,
        outcome: &str,
        detail: &serde_json::Value,
    ) -> Result<(), CoreError> {
        let now = now_rfc3339();
        let detail_json = serde_json::to_string(detail)
            .map_err(|e| CoreError::Internal(format!("failed to serialize audit detail: {e}")))?;

        sqlx::query(
            "INSERT INTO audit_logs (event_type, client_id, resource_id, actor, outcome, detail_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(event_type)
        .bind(client_id)
        .bind(resource_id)
        .bind(actor)
        .bind(outcome)
        .bind(detail_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogRecord>, CoreError> {
        let rows: Vec<AuditLogRow> = sqlx::query_as(
            "SELECT id, event_type, client_id, resource_id, actor, outcome, detail_json, created_at
             FROM audit_logs ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    event_type,
                    client_id,
                    resource_id,
                    actor,
                    outcome,
                    detail_json,
                    created_at,
                )| {
                    AuditLogRecord {
                        id,
                        event_type,
                        client_id,
                        resource_id,
                        actor,
                        outcome,
                        detail_json,
                        created_at,
                    }
                },
            )
            .collect())
    }

    pub async fn get_dashboard_overview(&self) -> Result<DashboardOverviewResponse, CoreError> {
        let (total_clients, active_clients, suspended_clients, revoked_clients, expired_clients): (
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'SUSPENDED' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'REVOKED' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'EXPIRED' THEN 1 ELSE 0 END), 0)
             FROM clients",
        )
        .fetch_one(&self.pool)
        .await?;

        let (total_authorizations, successful_decryptions, failed_authorizations): (i64, i64, i64) =
            sqlx::query_as(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END), 0)
                 FROM authorizations",
            )
            .fetch_one(&self.pool)
            .await?;

        let (key_rotations_count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'KEY_ROTATE'")
                .fetch_one(&self.pool)
                .await?;

        Ok(DashboardOverviewResponse {
            total_clients,
            active_clients,
            suspended_clients,
            revoked_clients,
            expired_clients,
            total_authorizations,
            successful_decryptions,
            failed_authorizations,
            key_rotations_count,
            server_time: now_rfc3339(),
        })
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

    pub async fn list_authorizations(
        &self,
        client_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuthorizationLogItem>, CoreError> {
        let capped_limit = limit.clamp(1, 500);
        let safe_offset = offset.max(0);
        let rows: Vec<AuthorizationRow> = sqlx::query_as(
            "SELECT authorization_id, client_id, resource_id, key_version, request_id, decision, deny_reason, issued_at, expires_at
             FROM authorizations
             WHERE (?1 IS NULL OR client_id = ?1)
             ORDER BY issued_at DESC
             LIMIT ?2 OFFSET ?3",
        )
        .bind(client_id)
        .bind(capped_limit)
        .bind(safe_offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(
                    authorization_id,
                    client_id,
                    resource_id,
                    key_version,
                    request_id,
                    decision,
                    deny_reason,
                    issued_at,
                    expires_at,
                )| AuthorizationLogItem {
                    authorization_id,
                    client_id,
                    resource_id,
                    key_version: key_version as KeyVersion,
                    request_id,
                    decision,
                    deny_reason,
                    issued_at,
                    expires_at,
                },
            )
            .collect())
    }

    pub async fn list_audit_logs_filtered(
        &self,
        client_id: Option<&str>,
        event_type: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditLogItem>, CoreError> {
        let capped_limit = limit.clamp(1, 500);
        let safe_offset = offset.max(0);
        let rows: Vec<AuditLogRow> = sqlx::query_as(
            "SELECT id, event_type, client_id, resource_id, actor, outcome, detail_json, created_at
             FROM audit_logs
             WHERE (?1 IS NULL OR client_id = ?1)
               AND (?2 IS NULL OR event_type = ?2)
             ORDER BY id DESC
             LIMIT ?3 OFFSET ?4",
        )
        .bind(client_id)
        .bind(event_type)
        .bind(capped_limit)
        .bind(safe_offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    event_type,
                    client_id,
                    resource_id,
                    actor,
                    outcome,
                    detail_json,
                    created_at,
                )| {
                    AuditLogItem {
                        id,
                        event_type,
                        client_id,
                        resource_id,
                        actor,
                        outcome,
                        detail_json,
                        created_at,
                    }
                },
            )
            .collect())
    }
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn is_expired(expires_at: Option<&str>) -> Result<bool, CoreError> {
    let Some(raw) = expires_at else {
        return Ok(false);
    };
    let parsed = DateTime::parse_from_rfc3339(raw)
        .map_err(|_| CoreError::Internal("invalid expires_at timestamp in DB".to_string()))?;
    Ok(parsed.with_timezone(&Utc) <= Utc::now())
}

fn parse_client_status(s: &str) -> Result<ClientStatus, CoreError> {
    match s {
        "ACTIVE" => Ok(ClientStatus::Active),
        "SUSPENDED" => Ok(ClientStatus::Suspended),
        "REVOKED" => Ok(ClientStatus::Revoked),
        "EXPIRED" => Ok(ClientStatus::Expired),
        other => Err(CoreError::Internal(format!(
            "unknown client status in DB: {other}"
        ))),
    }
}

fn parse_key_status(s: &str) -> Result<KeyStatus, CoreError> {
    match s {
        "ACTIVE" => Ok(KeyStatus::Active),
        "DECRYPT_ONLY" => Ok(KeyStatus::DecryptOnly),
        "REVOKED" => Ok(KeyStatus::Revoked),
        other => Err(CoreError::Internal(format!(
            "unknown key status in DB: {other}"
        ))),
    }
}
