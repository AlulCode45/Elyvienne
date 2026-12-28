use elyvienne_agent::error::AgentError;

pub const ELYVIENNE_OK: i32 = 0;
pub const ELYVIENNE_ERR_NULL_POINTER: i32 = -1;
pub const ELYVIENNE_ERR_INVALID_UTF8: i32 = -2;
pub const ELYVIENNE_ERR_INVALID_CONFIG: i32 = -3;
pub const ELYVIENNE_ERR_FILE_NOT_FOUND: i32 = -4;
pub const ELYVIENNE_ERR_CLIENT_ID_MISMATCH: i32 = -5;
pub const ELYVIENNE_ERR_RESOURCE_ID_MISMATCH: i32 = -6;
pub const ELYVIENNE_ERR_AUTHORIZATION_DENIED: i32 = -7;
pub const ELYVIENNE_ERR_CORE_UNAVAILABLE: i32 = -8;
pub const ELYVIENNE_ERR_DECRYPTION_FAILED: i32 = -9;
pub const ELYVIENNE_ERR_INTERNAL: i32 = -10;

pub(crate) fn map_agent_error(err: AgentError) -> i32 {
    match err {
        AgentError::Forbidden { .. } => ELYVIENNE_ERR_AUTHORIZATION_DENIED,
        AgentError::ServiceUnavailable(_) => ELYVIENNE_ERR_CORE_UNAVAILABLE,
        _ => ELYVIENNE_ERR_INTERNAL,
    }
}
