mod admins;
mod audit;
mod clients;
mod keys;
pub mod models;
mod policies;

pub use models::{AuditLogRecord, ClientKeyRecord, ClientRecord};

use crate::error::CoreError;
use chrono::{DateTime, Utc};
use elyvienne_common::domain::{AdminRole, ClientStatus, KeyStatus};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone)]
pub struct CoreRepository {
    pub(super) pool: SqlitePool,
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

pub(super) fn parse_client_status(s: &str) -> Result<ClientStatus, CoreError> {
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

pub(super) fn parse_key_status(s: &str) -> Result<KeyStatus, CoreError> {
    match s {
        "ACTIVE" => Ok(KeyStatus::Active),
        "DECRYPT_ONLY" => Ok(KeyStatus::DecryptOnly),
        "REVOKED" => Ok(KeyStatus::Revoked),
        other => Err(CoreError::Internal(format!(
            "unknown key status in DB: {other}"
        ))),
    }
}

pub(super) fn parse_admin_role(s: &str) -> Result<AdminRole, CoreError> {
    match s {
        "VIEWER" => Ok(AdminRole::Viewer),
        "OPERATOR" => Ok(AdminRole::Operator),
        "SECURITY_ADMIN" => Ok(AdminRole::SecurityAdmin),
        other => Err(CoreError::Internal(format!(
            "unknown admin role in DB: {other}"
        ))),
    }
}
