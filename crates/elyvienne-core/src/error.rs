use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use elyvienne_common::api::ApiErrorEnvelope;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("bad request: {code}: {message}")]
    BadRequest { code: &'static str, message: String },

    #[error("unauthorized: {code}: {message}")]
    Unauthorized { code: &'static str, message: String },

    #[error("forbidden: {code}: {message}")]
    Forbidden { code: &'static str, message: String },

    #[error("not found: {code}: {message}")]
    NotFound { code: &'static str, message: String },

    #[error("conflict: {code}: {message}")]
    Conflict { code: &'static str, message: String },

    #[error("too many requests: {code}: {message}")]
    TooManyRequests { code: &'static str, message: String },

    #[error("internal server error")]
    Internal(String),
}

impl CoreError {
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::BadRequest {
            code,
            message: message.into(),
        }
    }

    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::Unauthorized {
            code,
            message: message.into(),
        }
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::Forbidden {
            code,
            message: message.into(),
        }
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::NotFound {
            code,
            message: message.into(),
        }
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::Conflict {
            code,
            message: message.into(),
        }
    }

    pub fn too_many_requests(code: &'static str, message: impl Into<String>) -> Self {
        Self::TooManyRequests {
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for CoreError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::BadRequest { code, message } => (StatusCode::BAD_REQUEST, code, message),
            Self::Unauthorized { code, message } => (StatusCode::UNAUTHORIZED, code, message),
            Self::Forbidden { code, message } => (StatusCode::FORBIDDEN, code, message),
            Self::NotFound { code, message } => (StatusCode::NOT_FOUND, code, message),
            Self::Conflict { code, message } => (StatusCode::CONFLICT, code, message),
            Self::TooManyRequests { code, message } => {
                (StatusCode::TOO_MANY_REQUESTS, code, message)
            }
            Self::Internal(err) => {
                tracing::error!(error = %err, "internal core error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An internal error occurred".to_string(),
                )
            }
        };

        (status, Json(ApiErrorEnvelope::new(code, message))).into_response()
    }
}

impl From<sqlx::Error> for CoreError {
    fn from(err: sqlx::Error) -> Self {
        Self::Internal(err.to_string())
    }
}
