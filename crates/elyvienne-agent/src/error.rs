use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use elyvienne_common::api::ApiErrorEnvelope;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),

    #[error("authorization denied: {code}: {message}")]
    Forbidden { code: String, message: String },

    #[error("resource not found")]
    NotFound,

    #[error("method not allowed")]
    MethodNotAllowed,

    #[error("range not satisfiable")]
    RangeNotSatisfiable(u64),

    #[error("core authority unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("internal decryption error: {0}")]
    Internal(String),
}

impl IntoResponse for AgentError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                Json(ApiErrorEnvelope::new("BAD_REQUEST", msg)),
            )
                .into_response(),
            Self::Forbidden { code, message } => (
                StatusCode::FORBIDDEN,
                Json(ApiErrorEnvelope::new(code, message)),
            )
                .into_response(),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                Json(ApiErrorEnvelope::new(
                    "RESOURCE_NOT_FOUND",
                    "Requested encrypted resource was not found",
                )),
            )
                .into_response(),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(ApiErrorEnvelope::new(
                    "METHOD_NOT_ALLOWED",
                    "Only GET and HEAD are supported",
                )),
            )
                .into_response(),
            Self::RangeNotSatisfiable(total_len) => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [("content-range", format!("bytes */{total_len}"))],
                Json(ApiErrorEnvelope::new(
                    "RANGE_NOT_SATISFIABLE",
                    "Requested byte range is out of bounds",
                )),
            )
                .into_response(),
            Self::ServiceUnavailable(err) => {
                tracing::warn!(error = %err, "fail-closed: core authority unavailable");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ApiErrorEnvelope::new(
                        "AUTHORITY_UNAVAILABLE",
                        "Authorization service unavailable",
                    )),
                )
                    .into_response()
            }
            Self::Internal(err) => {
                tracing::error!(error = %err, "agent decryption or I/O failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiErrorEnvelope::new(
                        "DECRYPTION_ERROR",
                        "Failed to decrypt requested resource",
                    )),
                )
                    .into_response()
            }
        }
    }
}
