use super::models::AuditLogRecord;
use super::{CoreRepository, now_rfc3339};
use crate::error::CoreError;
use elyvienne_common::api::{
    AuditChainVerificationResponse, AuditLogItem, AuthorizationLogItem, DashboardOverviewResponse,
};
use elyvienne_common::domain::KeyVersion;
use sha2::{Digest, Sha256};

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

impl CoreRepository {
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

        let mut tx = self.pool.begin().await?;
        let last_row: Option<(String,)> =
            sqlx::query_as("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        let prev_hash = last_row
            .map(|(h,)| h)
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "0".repeat(64));

        let entry_hash = compute_audit_entry_hash(
            &prev_hash,
            event_type,
            client_id,
            resource_id,
            actor,
            outcome,
            &detail_json,
            &now,
        );

        sqlx::query(
            "INSERT INTO audit_logs (event_type, client_id, resource_id, actor, outcome, detail_json, created_at, prev_hash, entry_hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(event_type)
        .bind(client_id)
        .bind(resource_id)
        .bind(actor)
        .bind(outcome)
        .bind(detail_json)
        .bind(&now)
        .bind(&prev_hash)
        .bind(&entry_hash)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn verify_audit_chain(&self) -> Result<AuditChainVerificationResponse, CoreError> {
        type ChainRow = (
            i64,
            String,
            Option<String>,
            Option<String>,
            String,
            String,
            String,
            String,
            String,
            String,
        );
        let rows: Vec<ChainRow> = sqlx::query_as(
            "SELECT id, event_type, client_id, resource_id, actor, outcome, detail_json, created_at, prev_hash, entry_hash
             FROM audit_logs ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let total_entries = rows.len() as i64;
        let mut expected_prev = "0".repeat(64);
        let mut verified_entries: i64 = 0;

        for (
            id,
            event_type,
            client_id,
            resource_id,
            actor,
            outcome,
            detail_json,
            created_at,
            prev_hash,
            entry_hash,
        ) in rows
        {
            if prev_hash != expected_prev {
                return Ok(AuditChainVerificationResponse {
                    valid: false,
                    total_entries,
                    verified_entries,
                    broken_at_id: Some(id),
                    head_hash: Some(expected_prev),
                });
            }
            let recomputed = compute_audit_entry_hash(
                &prev_hash,
                &event_type,
                client_id.as_deref(),
                resource_id.as_deref(),
                &actor,
                &outcome,
                &detail_json,
                &created_at,
            );
            if recomputed != entry_hash {
                return Ok(AuditChainVerificationResponse {
                    valid: false,
                    total_entries,
                    verified_entries,
                    broken_at_id: Some(id),
                    head_hash: Some(expected_prev),
                });
            }
            expected_prev = entry_hash;
            verified_entries += 1;
        }

        Ok(AuditChainVerificationResponse {
            valid: true,
            total_entries,
            verified_entries,
            broken_at_id: None,
            head_hash: if total_entries > 0 {
                Some(expected_prev)
            } else {
                None
            },
        })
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

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash(
    prev_hash: &str,
    event_type: &str,
    client_id: Option<&str>,
    resource_id: Option<&str>,
    actor: &str,
    outcome: &str,
    detail_json: &str,
    created_at: &str,
) -> String {
    let payload = format!(
        "ELVN_AUDIT_V1|{prev_hash}|{event_type}|{}|{}|{actor}|{outcome}|{detail_json}|{created_at}",
        client_id.unwrap_or(""),
        resource_id.unwrap_or("")
    );
    hex::encode(Sha256::digest(payload.as_bytes()))
}
