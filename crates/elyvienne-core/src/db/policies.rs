use super::{CoreRepository, now_rfc3339};
use crate::error::CoreError;
use elyvienne_common::api::{ClientPolicyDto, UpsertClientPolicyRequest};

type PolicyRow = (String, String, Option<i64>, Option<i64>, String);

impl CoreRepository {
    pub async fn get_client_policy(
        &self,
        client_id: &str,
    ) -> Result<Option<ClientPolicyDto>, CoreError> {
        let row: Option<PolicyRow> = sqlx::query_as(
            "SELECT allowed_cidrs_json, allowed_resource_prefixes_json, allowed_utc_start_hour, allowed_utc_end_hour, updated_at
             FROM client_policies WHERE client_id = ?",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((cidrs_json, prefixes_json, start_opt, end_opt, updated_at)) = row else {
            return Ok(None);
        };

        let allowed_cidrs: Vec<String> = serde_json::from_str(&cidrs_json)
            .map_err(|e| CoreError::Internal(format!("invalid allowed_cidrs_json: {e}")))?;
        let allowed_resource_prefixes: Vec<String> =
            serde_json::from_str(&prefixes_json).map_err(|e| {
                CoreError::Internal(format!("invalid allowed_resource_prefixes_json: {e}"))
            })?;

        Ok(Some(ClientPolicyDto {
            client_id: client_id.to_string(),
            allowed_cidrs,
            allowed_resource_prefixes,
            allowed_utc_start_hour: start_opt.map(|h| h as u8),
            allowed_utc_end_hour: end_opt.map(|h| h as u8),
            updated_at,
        }))
    }

    pub async fn upsert_client_policy(
        &self,
        client_id: &str,
        req: &UpsertClientPolicyRequest,
    ) -> Result<ClientPolicyDto, CoreError> {
        let _ = self.get_client(client_id).await?;
        let now = now_rfc3339();
        let cidrs_json = serde_json::to_string(&req.allowed_cidrs)
            .map_err(|e| CoreError::Internal(format!("failed to serialize cidrs: {e}")))?;
        let prefixes_json = serde_json::to_string(&req.allowed_resource_prefixes)
            .map_err(|e| CoreError::Internal(format!("failed to serialize prefixes: {e}")))?;

        sqlx::query(
            "INSERT INTO client_policies (client_id, allowed_cidrs_json, allowed_resource_prefixes_json, allowed_utc_start_hour, allowed_utc_end_hour, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(client_id) DO UPDATE SET
                allowed_cidrs_json = excluded.allowed_cidrs_json,
                allowed_resource_prefixes_json = excluded.allowed_resource_prefixes_json,
                allowed_utc_start_hour = excluded.allowed_utc_start_hour,
                allowed_utc_end_hour = excluded.allowed_utc_end_hour,
                updated_at = excluded.updated_at",
        )
        .bind(client_id)
        .bind(&cidrs_json)
        .bind(&prefixes_json)
        .bind(req.allowed_utc_start_hour.map(i64::from))
        .bind(req.allowed_utc_end_hour.map(i64::from))
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(ClientPolicyDto {
            client_id: client_id.to_string(),
            allowed_cidrs: req.allowed_cidrs.clone(),
            allowed_resource_prefixes: req.allowed_resource_prefixes.clone(),
            allowed_utc_start_hour: req.allowed_utc_start_hour,
            allowed_utc_end_hour: req.allowed_utc_end_hour,
            updated_at: now,
        })
    }
}
