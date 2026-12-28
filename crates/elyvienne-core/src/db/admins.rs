use super::{CoreRepository, now_rfc3339, parse_admin_role};
use crate::error::CoreError;
use elyvienne_common::api::AdminUserSummary;
use elyvienne_common::domain::AdminRole;
use uuid::Uuid;

type AdminUserRow = (String, String, String, Option<String>, i64, String);

impl CoreRepository {
    pub async fn create_admin_user(
        &self,
        email: &str,
        role: AdminRole,
        token_sha256: &str,
        oidc_subject: Option<&str>,
    ) -> Result<AdminUserSummary, CoreError> {
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT user_id FROM admin_users WHERE email = ?")
                .bind(email)
                .fetch_optional(&self.pool)
                .await?;
        if existing.is_some() {
            return Err(CoreError::conflict(
                "ADMIN_ALREADY_EXISTS",
                format!("admin user '{email}' already exists"),
            ));
        }

        let user_id = format!("usr_{}", Uuid::now_v7());
        let now = now_rfc3339();
        let role_str = role.to_string();

        sqlx::query(
            "INSERT INTO admin_users (user_id, email, role, token_sha256, oidc_subject, active, created_at)
             VALUES (?, ?, ?, ?, ?, 1, ?)",
        )
        .bind(&user_id)
        .bind(email)
        .bind(&role_str)
        .bind(token_sha256)
        .bind(oidc_subject)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        Ok(AdminUserSummary {
            user_id,
            email: email.to_string(),
            role,
            oidc_subject: oidc_subject.map(ToString::to_string),
            active: true,
            created_at: now,
        })
    }

    pub async fn get_active_admin_by_token_hash(
        &self,
        token_sha256: &str,
    ) -> Result<Option<AdminUserSummary>, CoreError> {
        let row: Option<AdminUserRow> = sqlx::query_as(
            "SELECT user_id, email, role, oidc_subject, active, created_at
             FROM admin_users
             WHERE token_sha256 = ? AND active = 1",
        )
        .bind(token_sha256)
        .fetch_optional(&self.pool)
        .await?;

        let Some((user_id, email, role_str, oidc_subject, active, created_at)) = row else {
            return Ok(None);
        };

        Ok(Some(AdminUserSummary {
            user_id,
            email,
            role: parse_admin_role(&role_str)?,
            oidc_subject,
            active: active != 0,
            created_at,
        }))
    }

    pub async fn list_admin_users(&self) -> Result<Vec<AdminUserSummary>, CoreError> {
        let rows: Vec<AdminUserRow> = sqlx::query_as(
            "SELECT user_id, email, role, oidc_subject, active, created_at
             FROM admin_users
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(
                |(user_id, email, role_str, oidc_subject, active, created_at)| {
                    Ok(AdminUserSummary {
                        user_id,
                        email,
                        role: parse_admin_role(&role_str)?,
                        oidc_subject,
                        active: active != 0,
                        created_at,
                    })
                },
            )
            .collect()
    }

    pub async fn deactivate_admin_user(
        &self,
        user_id: &str,
    ) -> Result<AdminUserSummary, CoreError> {
        let row: Option<AdminUserRow> = sqlx::query_as(
            "SELECT user_id, email, role, oidc_subject, active, created_at
             FROM admin_users WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((uid, email, role_str, oidc_subject, _active, created_at)) = row else {
            return Err(CoreError::not_found(
                "ADMIN_NOT_FOUND",
                format!("admin user '{user_id}' not found"),
            ));
        };

        sqlx::query("UPDATE admin_users SET active = 0 WHERE user_id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;

        Ok(AdminUserSummary {
            user_id: uid,
            email,
            role: parse_admin_role(&role_str)?,
            oidc_subject,
            active: false,
            created_at,
        })
    }
}
