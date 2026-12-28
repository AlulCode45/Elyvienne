use crate::error::CoreError;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Mutex;

pub const DEFAULT_TIMESTAMP_SKEW_SECS: i64 = 30;
pub const DEFAULT_REPLAY_TTL_SECS: i64 = 60;
pub const DEFAULT_REPLAY_MAX_ENTRIES: usize = 100_000;

#[derive(Debug)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, i64>>,
    skew_secs: i64,
    ttl_secs: i64,
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_capacity(
            DEFAULT_TIMESTAMP_SKEW_SECS,
            DEFAULT_REPLAY_TTL_SECS,
            DEFAULT_REPLAY_MAX_ENTRIES,
        )
    }
}

impl ReplayCache {
    pub fn new(skew_secs: i64, ttl_secs: i64) -> Self {
        Self::with_capacity(skew_secs, ttl_secs, DEFAULT_REPLAY_MAX_ENTRIES)
    }

    pub fn with_capacity(skew_secs: i64, ttl_secs: i64, max_entries: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            skew_secs,
            ttl_secs,
            max_entries: max_entries.max(1),
        }
    }

    pub fn validate_and_record(&self, request_id: &str, timestamp: i64) -> Result<(), CoreError> {
        if request_id.trim().is_empty() || request_id.len() > 128 {
            return Err(CoreError::bad_request(
                "INVALID_REQUEST",
                "request_id must be 1..=128 characters",
            ));
        }

        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > self.skew_secs {
            return Err(CoreError::unauthorized(
                "TIMESTAMP_OUT_OF_WINDOW",
                "request timestamp is outside allowed clock skew window",
            ));
        }

        let mut guard = self
            .seen
            .lock()
            .map_err(|_| CoreError::Internal("replay cache mutex poisoned".to_string()))?;

        // Prune expired entries before checking capacity
        guard.retain(|_, &mut expires_at| expires_at > now);

        if guard.contains_key(request_id) {
            return Err(CoreError::unauthorized(
                "REPLAY_DETECTED",
                "duplicate request_id detected",
            ));
        }

        if guard.len() >= self.max_entries {
            return Err(CoreError::too_many_requests(
                "REPLAY_CACHE_SATURATED",
                "replay protection cache is temporarily saturated",
            ));
        }

        guard.insert(request_id.to_string(), now + self.ttl_secs);
        Ok(())
    }
}
